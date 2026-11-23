// Unit tests for cs_merge_engine.

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cs_merge_engine.h"
#include "cs_instruction_template.h"
#include "common_byte_strings.h"
#include "cs_token_account_cache.h"
#include "app_mem_utils.h"
#include "idl_kinds.h"

#define MAX_TEST_PORTS    4
#define MAX_TEST_RESETS   2
#define MAX_TEST_WRITABLE 4
#define MAX_TEST_HIDE     4
#define MAX_TEST_ACCOUNTS 6
#define MAX_TEST_FIELDS   4

// An item plus its backing template and substructure storage. Production
// heap-allocates these; tests back them with fixed local storage and wire the
// pointers.
typedef struct test_item_s {
    cs_instruction_result_t result;
    cs_instruction_template_t template;
    cs_value_flow_port_t ports[MAX_TEST_PORTS];
    cs_resolved_port_t resolved_ports[MAX_TEST_PORTS];
    cs_account_reset_t resets[MAX_TEST_RESETS];
    cs_resolved_reset_t resolved_resets[MAX_TEST_RESETS];
    const uint8_t *writable_accounts[MAX_TEST_WRITABLE];
    cs_hide_rule_t hide_rules[MAX_TEST_HIDE];
    cs_resolved_hide_rule_t resolved_hide_rules[MAX_TEST_HIDE];
    const uint8_t *accounts[MAX_TEST_ACCOUNTS];
    cs_display_field_t display_fields[MAX_TEST_FIELDS];
    idl_resolved_slot_t resolved[MAX_TEST_FIELDS];
    idl_resolved_leaf_t resolved_values[MAX_TEST_FIELDS];
} test_item_t;

static void item_init(test_item_t *item) {
    memset(item, 0, sizeof(*item));
    // A committed template always has an intent; the hidden tests clear it back to NULL.
    item->template.operation_type = "Transfer";
    item->template.ports = item->ports;
    item->template.account_resets = item->resets;
    item->template.hide_rules = item->hide_rules;
    item->result.template = &item->template;
    item->result.resolved_ports = item->resolved_ports;
    item->result.resolved_resets = item->resolved_resets;
    item->result.writable_accounts = item->writable_accounts;
    item->result.resolved_hide_rules = item->resolved_hide_rules;
    item->result.accounts = item->accounts;
    item->template.display_fields = item->display_fields;
    item->result.resolved = item->resolved;
    for (size_t f = 0; f < MAX_TEST_FIELDS; f++) {
        item->resolved[f].values = &item->resolved_values[f];
    }
    // What the finalize walk reports when every writable account resolved, which is
    // always the case for a legacy transaction and for a completely attested v0 one.
    // Tests that exercise an unresolved writable account clear it explicitly.
    item->result.writable_complete = true;
}

// Append a HIDE_RULE with a resolved target, in the same slot on both the template and the
// result the way the finalize walk parallels them. A NULL target stands for one that failed
// to resolve.
static void item_add_hide_rule(test_item_t *item,
                               uint8_t rule_set_index,
                               uint8_t condition,
                               const uint8_t *target) {
    size_t h = item->template.hide_rule_count;
    assert(h < MAX_TEST_HIDE);
    item->hide_rules[h].rule_set_index = rule_set_index;
    item->hide_rules[h].condition = condition;
    item->resolved_hide_rules[h].target = target;
    item->template.hide_rule_count++;
    item->result.resolved_hide_rule_count = item->template.hide_rule_count;
}

// Attach a raw ACTIVE_WHEN predicate stream to a port, as the finalize walk deep-copies it
// from the descriptor.
static void item_set_port_active_when(test_item_t *item,
                                      size_t port_index,
                                      uint8_t *stream,
                                      size_t size) {
    assert(port_index < item->template.port_count);
    item->ports[port_index].active_when = stream;
    item->ports[port_index].active_when_size = size;
}

// Turn an already added port into one whose account slots the transaction left unset.
static void item_set_port_account_unset(test_item_t *item, size_t port_index) {
    assert(port_index < item->template.port_count);
    item->resolved_ports[port_index].resolved = false;
    item->resolved_ports[port_index].account = NULL;
}

// Append an account to the instruction's raw account list, which accountUsedElsewhere reads. A
// NULL account stands for a slot whose address the device could not resolve.
static void item_add_account(test_item_t *item, const uint8_t *account) {
    size_t a = item->result.account_count;
    assert(a < MAX_TEST_ACCOUNTS);
    item->accounts[a] = account;
    item->result.account_count++;
}

// Append an ACCOUNT_PATH display field on accounts-array slot `account_index` resolving to a
// pubkey.
static void item_add_account_field(test_item_t *item,
                                   uint8_t account_index,
                                   const uint8_t *account) {
    size_t f = item->template.display_field_count;
    assert(f < MAX_TEST_FIELDS);
    item->display_fields[f].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    item->display_fields[f].account.index = account_index;
    item->resolved[f].values[0].kind = IDL_KIND_PUBKEY_32;
    item->resolved[f].values[0].value = account;
    item->resolved[f].values[0].value_size = 32;
    item->resolved[f].value_count = 1;
    item->template.display_field_count++;
    item->result.resolved_count = item->template.display_field_count;
}

// Bind a token account to a mint on the instruction, as the finalize walk resolves MINT_ASSOC.
static void item_set_mint_assoc(test_item_t *item,
                                const uint8_t *token_account,
                                const uint8_t *mint) {
    item->result.has_resolved_mint_assoc = true;
    item->result.mint_assoc_token_account = token_account;
    item->result.mint_assoc_mint = mint;
}

// Bind a token account to an owner on the instruction, as the finalize walk resolves OWNER_ASSOC.
static void item_set_owner_assoc(test_item_t *item,
                                 const uint8_t *token_account,
                                 const uint8_t *owner) {
    item->result.has_resolved_owner_assoc = true;
    item->result.owner_assoc_token_account = token_account;
    item->result.owner_assoc_owner = owner;
}

// Append a resolved port carrying a concrete little-endian u64 amount of lamports: the
// shape of a plain native transfer leg, which names its token as native.
static void item_add_port(test_item_t *item,
                          uint8_t direction,
                          const uint8_t *account,
                          const uint8_t *amount_le) {
    size_t p = item->template.port_count;
    assert(p < MAX_TEST_PORTS);
    item->ports[p].direction = direction;
    item->resolved_ports[p].resolved = true;
    item->resolved_ports[p].account = account;
    item->resolved_ports[p].account_index = (uint8_t) p;
    item->resolved_ports[p].value_kind = CS_VALUE_KIND_NATIVE;
    item->resolved_ports[p].amount_kind = CS_AMOUNT_KIND_NUMERIC;
    item->resolved_ports[p].amount_le = amount_le;
    item->resolved_ports[p].amount_size = 8;
    item->resolved_ports[p].amount_leaf_kind = IDL_KIND_U64;
    item->resolved_ports[p].token_kind = CS_TOKEN_KIND_NATIVE;
    item->template.port_count++;
    item->result.resolved_port_count = item->template.port_count;
}

// Append a resolved port that drains or fills the whole balance of an account, the
// amount the instruction data does not carry.
static void item_add_balance_port(test_item_t *item, uint8_t direction, const uint8_t *account) {
    item_add_port(item, direction, account, NULL);
    size_t p = item->template.port_count - 1;
    item->ports[p].amount.kind = CS_AMOUNT_KIND_BALANCE;
    item->resolved_ports[p].amount_kind = CS_AMOUNT_KIND_BALANCE;
    item->resolved_ports[p].amount_size = 0;
}

// Give one port a token identity.
static void item_set_port_mint(test_item_t *item, size_t port_index, const uint8_t *mint) {
    assert(port_index < item->template.port_count);
    item->resolved_ports[port_index].token_kind = CS_TOKEN_KIND_DIRECT;
    item->resolved_ports[port_index].mint = mint;
}

// Give one port a token reference the device could not resolve, as an unattested mint
// reaches the merge engine.
static void item_set_port_unresolved_token(test_item_t *item, size_t port_index) {
    assert(port_index < item->template.port_count);
    item->resolved_ports[port_index].token_kind = CS_TOKEN_KIND_RESOLVE;
    item->resolved_ports[port_index].mint = NULL;
}

// Give one port a DIRECT token whose mint path yielded nothing. It points into the
// instruction data rather than at an attestation, and is a reference the device could not
// read all the same.
static void item_set_port_unresolved_direct_token(test_item_t *item, size_t port_index) {
    assert(port_index < item->template.port_count);
    item->resolved_ports[port_index].token_kind = CS_TOKEN_KIND_DIRECT;
    item->resolved_ports[port_index].mint = NULL;
}

static void item_set_port_value_kind(test_item_t *item, size_t port_index, uint8_t value_kind) {
    assert(port_index < item->template.port_count);
    item->resolved_ports[port_index].value_kind = value_kind;
}

// Append an ACCOUNT_RESET establishing a balance for an account, in the native domain the
// ports default to. A NULL amount stands for an absent RESET_VALUE, which the spec reads as
// an implicit zero.
static void item_add_reset(test_item_t *item, const uint8_t *account, const uint8_t *amount_le) {
    size_t r = item->template.account_reset_count;
    assert(r < MAX_TEST_RESETS);
    item->resolved_resets[r].account = account;
    item->resets[r].value_kind = CS_VALUE_KIND_NATIVE;
    item->resolved_resets[r].value_kind = CS_VALUE_KIND_NATIVE;
    item->resolved_resets[r].token_kind = CS_TOKEN_KIND_NATIVE;
    if (amount_le != NULL) {
        item->resolved_resets[r].has_amount = true;
        item->resolved_resets[r].amount_le = amount_le;
        item->resolved_resets[r].amount_size = 8;
        item->resolved_resets[r].amount_leaf_kind = IDL_KIND_U64;
        item->resets[r].has_reset_value = true;
    }
    item->template.account_reset_count++;
    item->result.resolved_reset_count = item->template.account_reset_count;
}

// Drop every port the item declares, for an instruction that moves no value.
static void item_clear_ports(test_item_t *item) {
    item->template.port_count = 0;
    item->result.resolved_port_count = 0;
}

// Drop every ACCOUNT_RESET the item declares, for a template that vouches for nothing.
static void item_clear_resets(test_item_t *item) {
    item->template.account_reset_count = 0;
    item->result.resolved_reset_count = 0;
}

// Move the last reset into the SPL token domain of one mint, as a descriptor naming a TOKEN
// does. The domain decides which legs the reset can speak for.
static void item_set_last_reset_token_domain(test_item_t *item, const uint8_t *mint) {
    assert(item->template.account_reset_count > 0);
    size_t r = item->template.account_reset_count - 1;
    item->resets[r].value_kind = CS_VALUE_KIND_SPL_TOKEN;
    item->resets[r].has_token = true;
    item->resets[r].token.kind = CS_TOKEN_KIND_DIRECT;
    item->resolved_resets[r].value_kind = CS_VALUE_KIND_SPL_TOKEN;
    item->resolved_resets[r].token_kind = CS_TOKEN_KIND_DIRECT;
    item->resolved_resets[r].mint = mint;
}

static void item_set_last_reset_requires_zero_pre_balance(test_item_t *item) {
    assert(item->template.account_reset_count > 0);
    item->resets[item->template.account_reset_count - 1].require_pre_balance_zero = true;
}

static void item_set_last_reset_requires_zero_native_pre_balance(test_item_t *item) {
    assert(item->template.account_reset_count > 0);
    item->resets[item->template.account_reset_count - 1].require_native_pre_balance_zero = true;
}

// Restrict the last reset to consumers of one program, optionally to instructions
// whose data starts with one of the given discriminator prefixes.
static void item_set_last_reset_scope(test_item_t *item,
                                      const uint8_t *program_id,
                                      cs_reset_consumer_t *consumers,
                                      size_t consumer_count) {
    assert(item->template.account_reset_count > 0);
    size_t r = item->template.account_reset_count - 1;
    item->resets[r].has_scope = true;
    item->resets[r].scope.has_program_id = true;
    memcpy(item->resets[r].scope.scope_program_id, program_id, 32);
    item->resets[r].scope.consumers = consumers;
    item->resets[r].scope.consumer_count = consumer_count;
}

// Restrict the last reset with a witnessed scope: the instruction writes its snapshot to
// `ledger`, and each consumer entry reads it at its own CONSUMER_ACCOUNT_INDEX. A NULL ledger
// stands for a WITNESS_RESET_INDEX slot whose address the device could not resolve.
static void item_set_last_reset_witness(test_item_t *item,
                                        const uint8_t *program_id,
                                        const uint8_t *ledger,
                                        cs_reset_consumer_t *consumers,
                                        size_t consumer_count) {
    item_set_last_reset_scope(item, program_id, consumers, consumer_count);
    size_t r = item->template.account_reset_count - 1;
    item->resets[r].scope.has_witness = true;
    item->resolved_resets[r].witness_ledger_account = ledger;
}

// Identify the instruction the way the finalize walk does, so a reset scope can
// match (or refuse) it.
static void item_set_identity(test_item_t *item,
                              const uint8_t *program_id,
                              const uint8_t *instruction_data,
                              size_t instruction_data_size) {
    memcpy(item->template.program_id, program_id, 32);
    item->result.instruction_data = instruction_data;
    item->result.instruction_data_size = instruction_data_size;
}

static void item_add_writable(test_item_t *item, const uint8_t *account) {
    assert(item->result.writable_account_count < MAX_TEST_WRITABLE);
    item->writable_accounts[item->result.writable_account_count] = account;
    item->result.writable_account_count++;
}

// 32-byte pubkey fixtures, distinguished by their first byte.
static const uint8_t ACCT_SOURCE[32] = {0xA0};
static const uint8_t ACCT_JUNCTION[32] = {0xB0};
static const uint8_t ACCT_DEST[32] = {0xC0};
static const uint8_t ACCT_OTHER[32] = {0xD0};
static const uint8_t ACCT_FAR[32] = {0xE0};
// The junction of a second, unrelated chain, so one collapse can be made to happen
// alongside another without the two sharing an account.
static const uint8_t ACCT_SIDE[32] = {0xF0};

static const uint8_t MINT_X[32] = {0x11};
// The mint a native leg states, so a wrap can be told from an unrelated token.
static const uint8_t MINT_WSOL[32] = {MINT_WRAPPED_SOL};
static const uint8_t MINT_Y[32] = {0x22};
static const uint8_t MINT_Z[32] = {0x33};

static const uint8_t PROGRAM_TOKEN[32] = {0x51};
static const uint8_t PROGRAM_OTHER[32] = {0x52};

// Little-endian u64 amount fixtures.
static const uint8_t AMT_0[8] = {0, 0, 0, 0, 0, 0, 0, 0};
static const uint8_t AMT_50[8] = {50, 0, 0, 0, 0, 0, 0, 0};
static const uint8_t AMT_100[8] = {100, 0, 0, 0, 0, 0, 0, 0};
static const uint8_t AMT_101[8] = {101, 0, 0, 0, 0, 0, 0, 0};

// Append a resolved port declaring an account coming into existence rather than value
// moving: a zero amount under no token at all.
static void item_add_creation_port(test_item_t *item, uint8_t direction, const uint8_t *account) {
    item_add_port(item, direction, account, AMT_0);
    item->resolved_ports[item->template.port_count - 1].token_kind = CS_TOKEN_KIND_NULL;
}

// Append a spend from the account, then a second spend from ACCT_OTHER so that an earlier
// single credit of the account offers a leg count the merge scan cannot pair.
static void item_add_unmergeable_spend(test_item_t *item,
                                       const uint8_t *account,
                                       const uint8_t *amount_le) {
    item_add_port(item, CS_PORT_DIRECTION_INPUT, account, amount_le);
    item_add_port(item, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, amount_le);
}

// Instruction data of the wrap instruction used by the symbolic-junction fixtures.
static const uint8_t WRAP_DATA[4] = {0x11, 0x22, 0x33, 0x44};

// Instruction data of the two instructions resting a whole-balance leg on the same
// account in the scoped-reset fixtures.
static const uint8_t FILL_DATA[2] = {0xA1, 0xA2};
static const uint8_t DRAIN_DATA[2] = {0xB1, 0xB2};

// Device signer and another transaction signer, for isSigner / isAnotherSigner.
static const uint8_t SIGNER_DEVICE[32] = {0x71};
static const uint8_t SIGNER_OTHER[32] = {0x72};

#define MAX_TEST_SIGNERS 4

// A merge context plus the header and owner-binding storage its pointers reference.
typedef struct test_context_s {
    cs_merge_context_t context;
    MessageHeader header;
    Pubkey signer_pubkeys[MAX_TEST_SIGNERS];
    cs_owner_binding_t owner_bindings[MAX_TEST_SIGNERS];
} test_context_t;

// Start a context with the given device signer and no transaction signer declared yet.
static void context_init(test_context_t *ctx, const uint8_t *device_signer) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->header.pubkeys = ctx->signer_pubkeys;
    ctx->context.header = &ctx->header;
    ctx->context.device_signer = device_signer;
    ctx->context.owner_bindings = ctx->owner_bindings;
}

// Declare one transaction signer in the header's leading signer slots.
static void context_add_signer(test_context_t *ctx, const uint8_t *signer) {
    size_t s = ctx->header.pubkeys_header.num_required_signatures;
    assert(s < MAX_TEST_SIGNERS);
    memcpy(ctx->signer_pubkeys[s].data, signer, 32);
    ctx->header.pubkeys_header.num_required_signatures++;
    ctx->header.pubkeys_header.pubkeys_length++;
}

// Bind a token account to the wallet that owns it, from the given walked instruction on.
static void context_add_owner_binding(test_context_t *ctx,
                                      const uint8_t *token_account,
                                      const uint8_t *owner,
                                      size_t first_instruction_in_effect) {
    size_t b = ctx->context.owner_binding_count;
    assert(b < MAX_TEST_SIGNERS);
    ctx->owner_bindings[b].token_account = token_account;
    ctx->owner_bindings[b].owner = owner;
    ctx->owner_bindings[b].first_instruction_in_effect = first_instruction_in_effect;
    ctx->context.owner_binding_count++;
}

// ---- Fixtures shared by the symbolic-junction tests -------------------------

// The wrap shape: a lamport transfer whose destination the next instruction reads
// as a token balance, converting the form of the value without naming an amount.
//
//   create      out (junction, 0, no token) + reset(junction)
//   transfer    in (source, 100)   -> out (junction, 100)
//   wrap        in (junction, all) -> out (junction, all as MINT_X)
//
// The reset is what lets the device trust the junction balance; every test below
// varies one part of that trust and checks the collapse follows.
static void build_wrap_chain(test_item_t *create, test_item_t *transfer, test_item_t *wrap) {
    item_init(create);
    item_init(transfer);
    item_init(wrap);

    item_add_creation_port(create, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_reset(create, ACCT_JUNCTION, NULL);

    item_add_port(transfer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);

    item_add_balance_port(wrap, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(wrap, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_set_port_value_kind(wrap, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(wrap, 1, MINT_X);
    item_set_identity(wrap, PROGRAM_TOKEN, WRAP_DATA, sizeof(WRAP_DATA));
}

// The shape where both sides of the junction move a whole balance, so a reset scope has
// two instructions to admit rather than one.
//
//   snapshot    reset(junction), writes the junction, declares no port
//   fill        in (source, 100)   -> out (junction, all)
//   drain       in (junction, all) -> out (dest, all)
//
// The fill belongs to the program that declares the reset; the drain's program is the
// caller's choice, which is what decides whether the scope covers the whole collapse.
static void build_snapshot_chain(test_item_t *snapshot,
                                 test_item_t *fill,
                                 test_item_t *drain,
                                 const uint8_t *drain_program) {
    item_init(snapshot);
    item_init(fill);
    item_init(drain);

    item_add_reset(snapshot, ACCT_JUNCTION, NULL);
    item_add_writable(snapshot, ACCT_JUNCTION);

    item_add_port(fill, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_balance_port(fill, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_set_identity(fill, PROGRAM_TOKEN, FILL_DATA, sizeof(FILL_DATA));

    item_add_balance_port(drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(drain, drain_program, DRAIN_DATA, sizeof(DRAIN_DATA));
}

// ---- Entry-point guards -----------------------------------------------------

// Instructions that declare no value flow at all cannot form a junction.
static void test_no_ports_all_survive(void) {
    printf("  test_no_ports_all_survive\n");
    mock_mem_reset();

    cs_instruction_result_t instrs[3];
    memset(instrs, 0, sizeof(instrs));
    bool survivors[3] = {false, false, false};

    assert(cs_merge_engine_run(instrs, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

static void test_zero_instructions(void) {
    printf("  test_zero_instructions\n");
    mock_mem_reset();

    assert(cs_merge_engine_run(NULL, 0, NULL, NULL) == 0);
    assert(mock_mem_outstanding() == 0);
}

static void test_null_with_nonzero_count(void) {
    printf("  test_null_with_nonzero_count\n");

    bool survivors[1];
    assert(cs_merge_engine_run(NULL, 3, NULL, survivors) == -1);
}

static void test_null_survivors_with_nonzero_count(void) {
    printf("  test_null_survivors_with_nonzero_count\n");

    cs_instruction_result_t instr;
    memset(&instr, 0, sizeof(instr));
    assert(cs_merge_engine_run(&instr, 1, NULL, NULL) == -1);
}

static void test_single_instruction(void) {
    printf("  test_single_instruction\n");
    mock_mem_reset();

    cs_instruction_result_t instr;
    memset(&instr, 0, sizeof(instr));
    bool survivor = false;

    assert(cs_merge_engine_run(&instr, 1, NULL, &survivor) == 0);
    assert(survivor == true);
    assert(mock_mem_outstanding() == 0);
}

// The scratch allocation cannot be satisfied: the run reports failure and leaks
// nothing.
static void test_scratch_allocation_failure(void) {
    printf("  test_scratch_allocation_failure\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {true, true};

    mock_mem_fail_after(0);
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == -1);
    mock_mem_fail_after(-1);
    assert(mock_mem_outstanding() == 0);
}

// The first scratch allocation succeeds and a later one fails: the free path must
// still release what was taken.
static void test_partial_allocation_failure(void) {
    printf("  test_partial_allocation_failure\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {true, true};

    mock_mem_fail_after(1);
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == -1);
    mock_mem_fail_after(-1);
    assert(mock_mem_outstanding() == 0);
}

// ---- Exact relay ------------------------------------------------------------

// A -> junction -> B relaying the exact same amount: A is dropped, and B's input
// leg takes on A's source so the review names the real origin.
static void test_exact_relay_collapses_and_propagates(void) {
    printf("  test_exact_relay_collapses_and_propagates\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    // The rewritten leg keeps the survivor's own accounts-array slot, which is what
    // the display renderer matches a field override against.
    assert(items[1].resolved_ports[0].account_index == 0);
    assert(mock_mem_outstanding() == 0);
}

// The fee relay of the spec: A takes 101 and passes 100 on. B survives with A's 101 on its input
// leg, and each leg keeps the instruction-data leaf B read its own amount from.
static void test_exact_relay_keeps_the_survivor_leaf(void) {
    printf("  test_exact_relay_keeps_the_survivor_leaf\n");
    mock_mem_reset();

    const uint8_t a_input_leaf[8] = {101};
    const uint8_t a_output_leaf[8] = {100};
    const uint8_t b_amount_leaf[8] = {100};
    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, a_input_leaf);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, a_output_leaf);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, b_amount_leaf);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, b_amount_leaf);
    a.resolved_ports[0].instruction_amount_le = a_input_leaf;
    a.resolved_ports[1].instruction_amount_le = a_output_leaf;
    b.resolved_ports[0].instruction_amount_le = b_amount_leaf;
    b.resolved_ports[1].instruction_amount_le = b_amount_leaf;

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[1].resolved_ports[0].amount_le == a_input_leaf);
    assert(items[1].resolved_ports[0].instruction_amount_le == b_amount_leaf);
    assert(items[1].resolved_ports[1].amount_le == b_amount_leaf);
    assert(items[1].resolved_ports[1].instruction_amount_le == b_amount_leaf);
    assert(mock_mem_outstanding() == 0);
}

// Junction amounts differ: not a relay, both survive.
static void test_exact_relay_amount_mismatch(void) {
    printf("  test_exact_relay_amount_mismatch\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_101);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_101);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// Upstream output and downstream input name different accounts: no junction.
static void test_account_mismatch(void) {
    printf("  test_account_mismatch\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// Same junction account and amount but incompatible mints: no merge.
static void test_token_mismatch(void) {
    printf("  test_token_mismatch\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_mint(&a, 1, MINT_X);
    item_set_port_mint(&b, 0, MINT_Y);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// A junction may change the form of value: lamports land in an account the next
// instruction reads as an SPL balance. Both legs still declare the same concrete
// amount, so the relay collapses into the form-changing instruction, which is the
// one that carries the intent.
static void test_value_kind_change_collapses(void) {
    printf("  test_value_kind_change_collapses\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_value_kind(&b, 0, CS_VALUE_KIND_SPL_TOKEN);
    // What makes this a wrap rather than two unrelated assets meeting: the token side
    // holds wrapped SOL, which is the identity the lamport side states.
    item_set_port_mint(&b, 0, MINT_WSOL);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// Lamports go from the user wallet to an account of the attacker, and the reviewed token
// transfer draws on that same account. The host makes both raw amounts equal. Only the token
// identity tells the two apart, and a native leg states the wrapped-SOL mint: nothing merges,
// and the lamport transfer keeps its own screen.
static void test_lamports_do_not_fuse_with_a_token(void) {
    printf("  test_lamports_do_not_fuse_with_a_token\n");
    mock_mem_reset();

    test_item_t sol_transfer;
    test_item_t token_transfer;
    item_init(&sol_transfer);
    item_init(&token_transfer);
    item_add_port(&sol_transfer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&sol_transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&token_transfer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&token_transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_value_kind(&token_transfer, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&token_transfer, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&token_transfer, 0, MINT_X);
    item_set_port_mint(&token_transfer, 1, MINT_X);

    cs_instruction_result_t items[2] = {sol_transfer.result, token_transfer.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    // The token transfer still names the account it draws on, not the user's wallet.
    assert(items[1].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// A token reference no attestation resolved states nothing, and nothing is not an
// agreement: the device cannot tell whether the leg carries what the other side does.
static void test_unresolved_mint_does_not_fuse_with_lamports(void) {
    printf("  test_unresolved_mint_does_not_fuse_with_lamports\n");
    mock_mem_reset();

    test_item_t sol_transfer;
    test_item_t token_transfer;
    item_init(&sol_transfer);
    item_init(&token_transfer);
    item_add_port(&sol_transfer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&sol_transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&token_transfer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&token_transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_value_kind(&token_transfer, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_unresolved_token(&token_transfer, 0);

    cs_instruction_result_t items[2] = {sol_transfer.result, token_transfer.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// Two unknowns are not a match either. Neither leg said what it carries.
static void test_two_unresolved_mints_do_not_fuse(void) {
    printf("  test_two_unresolved_mints_do_not_fuse\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_unresolved_token(&a, 1);
    item_set_port_unresolved_token(&b, 0);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// A leg claiming no token because it moves no value contradicts nothing, so a creation
// marker still collapses into the instruction that uses the account it opened.
static void test_creation_marker_agrees_with_a_stated_mint(void) {
    printf("  test_creation_marker_agrees_with_a_stated_mint\n");
    mock_mem_reset();

    test_item_t marker;
    test_item_t token_move;
    item_init(&marker);
    item_init(&token_move);
    item_add_creation_port(&marker, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE);
    item_add_creation_port(&marker, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&token_move, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_0);
    item_add_port(&token_move, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_0);
    item_set_port_value_kind(&token_move, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&token_move, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&token_move, 0, MINT_X);
    item_set_port_mint(&token_move, 1, MINT_X);

    cs_instruction_result_t items[2] = {marker.result, token_move.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// The instruction to be folded away must pair its own sides one-for-one: an
// asymmetric one carries value the survivor could not account for.
static void test_asymmetric_consumed_refused(void) {
    printf("  test_asymmetric_consumed_refused\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// A -> B -> C, each an exact relay: A and B drop, and C's input leg carries the
// origin propagated the whole way down the chain.
static void test_three_link_chain(void) {
    printf("  test_three_link_chain\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    test_item_t c;
    item_init(&a);
    item_init(&b);
    item_init(&c);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_add_port(&c, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_port(&c, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {a.result, b.result, c.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// An instruction with no output ports never feeds a junction and always survives.
static void test_no_output_ports(void) {
    printf("  test_no_output_ports\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// Legs of one junction that support different rules do not agree, so the junction
// supports none of them.
static void test_legs_disagree_on_rule(void) {
    printf("  test_legs_disagree_on_rule\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_balance_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// ---- Scan reach -------------------------------------------------------------

// An unrelated instruction between the two legs of a chain does not prevent the
// collapse: it touches none of the junction accounts.
static void test_non_adjacent_chain_collapses(void) {
    printf("  test_non_adjacent_chain_collapses\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t unrelated;
    test_item_t b;
    item_init(&a);
    item_init(&unrelated);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&unrelated, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_add_port(&unrelated, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_50);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {a.result, unrelated.result, b.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// An instruction that may write the junction stops the scan: what it leaves in the
// account is unknown, so a later leg cannot be assumed to carry the same value.
static void test_writable_overlap_stops_the_scan(void) {
    printf("  test_writable_overlap_stops_the_scan\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t toucher;
    test_item_t b;
    item_init(&a);
    item_init(&toucher);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&toucher, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_add_port(&toucher, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_50);
    item_add_writable(&toucher, ACCT_JUNCTION);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {a.result, toucher.result, b.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// An intervening instruction whose writable accounts could not all be resolved
// might write the junction, so the scan stops there too.
static void test_incomplete_writable_list_stops_the_scan(void) {
    printf("  test_incomplete_writable_list_stops_the_scan\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t unresolved;
    test_item_t b;
    item_init(&a);
    item_init(&unresolved);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&unresolved, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_add_port(&unresolved, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_50);
    unresolved.result.writable_complete = false;
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {a.result, unresolved.result, b.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// ---- Roles ------------------------------------------------------------------

// A transformer states what the movement achieves, so it survives even where the
// rule default would have folded it away. Without this the swap's intent would
// vanish behind the plain transfer that follows it.
static void test_transformer_survives_over_rule_default(void) {
    printf("  test_transformer_survives_over_rule_default\n");
    mock_mem_reset();

    test_item_t swap;
    test_item_t transfer;
    item_init(&swap);
    item_init(&transfer);
    item_add_port(&swap, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&swap, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_mint(&swap, 0, MINT_X);
    item_set_port_mint(&swap, 1, MINT_Y);
    item_add_port(&transfer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);
    item_add_port(&transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_50);
    item_set_port_mint(&transfer, 0, MINT_Y);
    item_set_port_mint(&transfer, 1, MINT_Y);

    cs_instruction_result_t items[2] = {swap.result, transfer.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
    // The swap now names the final destination instead of the intermediate account.
    assert(items[0].resolved_ports[1].account == ACCT_DEST);
    assert(items[0].resolved_ports[1].units == CS_PORT_UNITS_ORIGINAL);
    assert(mock_mem_outstanding() == 0);
}

// A leg whose token went unread may carry any token, so only a resolved leg can say the form
// did not change: the instruction survives as a transformer instead of being folded away.
static void test_unread_far_leg_token_makes_a_transformer(void) {
    printf("  test_unread_far_leg_token_makes_a_transformer\n");
    mock_mem_reset();

    test_item_t unread;
    test_item_t transfer;
    item_init(&unread);
    item_init(&transfer);
    item_add_port(&unread, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&unread, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_value_kind(&unread, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&unread, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_unresolved_token(&unread, 0);
    item_set_port_mint(&unread, 1, MINT_X);
    item_add_port(&transfer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&transfer, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_value_kind(&transfer, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&transfer, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&transfer, 0, MINT_X);
    item_set_port_mint(&transfer, 1, MINT_X);

    cs_instruction_result_t items[2] = {unread.result, transfer.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
    assert(items[0].resolved_ports[1].account == ACCT_DEST);
    assert(mock_mem_outstanding() == 0);
}

// Two transformers over an exact relay leave the rule to consume the upstream one, and the
// survivor takes on its far leg with the token still unread rather than its own mint.
static void test_unread_far_leg_token_propagates_between_transformers(void) {
    printf("  test_unread_far_leg_token_propagates_between_transformers\n");
    mock_mem_reset();

    test_item_t unread;
    test_item_t swap;
    item_init(&unread);
    item_init(&swap);
    item_add_port(&unread, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&unread, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&unread, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&unread, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_unresolved_token(&unread, 0);
    unread.resolved_ports[0].account_display_mint = ACCT_SOURCE;
    item_set_port_mint(&unread, 1, MINT_Y);
    item_add_port(&swap, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);
    item_add_port(&swap, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_50);
    item_set_port_value_kind(&swap, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&swap, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&swap, 0, MINT_Y);
    swap.resolved_ports[0].account_display_mint = MINT_Y;
    item_set_port_mint(&swap, 1, MINT_Z);

    cs_instruction_result_t items[2] = {unread.result, swap.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[1].resolved_ports[0].amount_le == AMT_100);
    assert(items[1].resolved_ports[0].token_kind == CS_TOKEN_KIND_RESOLVE);
    assert(items[1].resolved_ports[0].mint == NULL);
    assert(cs_port_token_is_unread(&items[1].resolved_ports[0]));
    assert(items[1].resolved_ports[0].account_display_mint == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// The downstream swap survives two chained swaps and takes on the upstream input, which is
// a token its own descriptor did not describe.
static void test_chained_transformers_rewrite_the_units(void) {
    printf("  test_chained_transformers_rewrite_the_units\n");
    mock_mem_reset();

    test_item_t first_swap;
    test_item_t second_swap;
    item_init(&first_swap);
    item_init(&second_swap);
    item_add_port(&first_swap, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&first_swap, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_mint(&first_swap, 0, MINT_X);
    item_set_port_mint(&first_swap, 1, MINT_Y);
    item_add_port(&second_swap, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);
    item_add_port(&second_swap, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_50);
    item_set_port_mint(&second_swap, 0, MINT_Y);
    item_set_port_mint(&second_swap, 1, MINT_Z);

    cs_instruction_result_t items[2] = {first_swap.result, second_swap.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].amount_le == AMT_100);
    assert(items[1].resolved_ports[0].mint == MINT_X);
    assert(items[1].resolved_ports[0].units == CS_PORT_UNITS_REWRITTEN);
    assert(cs_port_stated_mint(&items[1].resolved_ports[0]) == MINT_X);
    assert(items[1].resolved_ports[1].units == CS_PORT_UNITS_ORIGINAL);
    assert(mock_mem_outstanding() == 0);
}

// ---- Symbolic junction ------------------------------------------------------

// The wrap chain collapses: the reset vouches for the junction balance, no other
// instruction could have fed it, and the surviving transfer takes on the token the
// wrap produced while keeping its own concrete amount.
static void test_symbolic_junction_collapses(void) {
    printf("  test_symbolic_junction_collapses\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    const uint8_t transfer_amount_leaf[8] = {100};
    for (size_t p = 0; p < transfer.template.port_count; p++) {
        transfer.resolved_ports[p].amount_le = transfer_amount_leaf;
        transfer.resolved_ports[p].instruction_amount_le = transfer_amount_leaf;
    }

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == false);
    assert(items[1].resolved_ports[1].instruction_amount_le == transfer_amount_leaf);

    // The transfer's output leg now names the token the wrap produced, at the amount the
    // transfer itself declared. The value kind stays with that amount: the figure is a
    // number of lamports, so it is not restated as a number of token units.
    assert(items[1].resolved_ports[1].account == ACCT_JUNCTION);
    assert(items[1].resolved_ports[1].value_kind == CS_VALUE_KIND_NATIVE);
    assert(items[1].resolved_ports[1].mint == MINT_X);
    assert(items[1].resolved_ports[1].amount_le == transfer_amount_leaf);
    assert(items[1].resolved_ports[1].is_symbolic == false);
    assert(mock_mem_outstanding() == 0);
}

// The wrap chain keeps the transfer's figure of lamports under the token the wrap produced,
// so the leg no longer states the token its figure is measured in.
static void test_kept_figure_under_another_token_is_split(void) {
    printf("  test_kept_figure_under_another_token_is_split\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);
    assert(items[1].resolved_ports[1].amount_le == AMT_100);
    assert(items[1].resolved_ports[1].mint == MINT_X);
    assert(items[1].resolved_ports[1].units == CS_PORT_UNITS_SPLIT);
    assert(mock_mem_outstanding() == 0);
}

// Wrapping into wrapped SOL states the token lamports already are, so the kept figure is still
// measured in the token the leg states.
static void test_kept_figure_under_its_own_token_keeps_the_units(void) {
    printf("  test_kept_figure_under_its_own_token_keeps_the_units\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_port_mint(&wrap, 1, MINT_WSOL);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);
    assert(items[1].resolved_ports[1].amount_le == AMT_100);
    assert(items[1].resolved_ports[1].mint == MINT_WSOL);
    assert(items[1].resolved_ports[1].units == CS_PORT_UNITS_ORIGINAL);
    assert(mock_mem_outstanding() == 0);
}

// Without an ACCOUNT_RESET nothing vouches for the junction balance, so the device
// cannot tell what the wrap moves and both instructions are shown.
static void test_symbolic_junction_without_reset_refused(void) {
    printf("  test_symbolic_junction_without_reset_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// A reset scoped to another program does not vouch for this consumer.
static void test_reset_scope_program_mismatch_refused(void) {
    printf("  test_reset_scope_program_mismatch_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_scope(&create, PROGRAM_OTHER, NULL, 0);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// A reset scoped to the wrap's program with no discriminator list vouches for every
// instruction of that program. The transfer filling the junction belongs to another
// program and the scope never covers it, because its leg names a number and needs
// nothing taken on trust. This is what keeps the ledger-snapshot shape collapsible.
static void test_reset_scope_program_only_admits(void) {
    printf("  test_reset_scope_program_only_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_scope(&create, PROGRAM_TOKEN, NULL, 0);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);
    assert(mock_mem_outstanding() == 0);
}

// A discriminator prefix the consumer's instruction data starts with vouches for it.
static void test_reset_scope_discriminator_admits(void) {
    printf("  test_reset_scope_discriminator_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    uint8_t other_prefix[2] = {0xEE, 0xFF};
    uint8_t wrap_prefix[2] = {0x11, 0x22};
    cs_reset_consumer_t consumers[2] = {
        {.discriminator = other_prefix, .discriminator_size = sizeof(other_prefix)},
        {.discriminator = wrap_prefix, .discriminator_size = sizeof(wrap_prefix)},
    };
    item_set_last_reset_scope(&create, PROGRAM_TOKEN, consumers, 2);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);
    assert(mock_mem_outstanding() == 0);
}

// An empty prefix in the list admits every instruction of the scoped program. The entry
// carries a NULL data pointer, which the compare must not hand to memcmp.
static void test_reset_scope_empty_discriminator_admits(void) {
    printf("  test_reset_scope_empty_discriminator_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    uint8_t other_prefix[2] = {0xEE, 0xFF};
    cs_reset_consumer_t consumers[2] = {
        {.discriminator = other_prefix, .discriminator_size = sizeof(other_prefix)},
        {.discriminator = NULL, .discriminator_size = 0},
    };
    item_set_last_reset_scope(&create, PROGRAM_TOKEN, consumers, 2);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);
    assert(mock_mem_outstanding() == 0);
}

// The consumer's instruction data starts with none of the scoped prefixes.
static void test_reset_scope_discriminator_mismatch_refused(void) {
    printf("  test_reset_scope_discriminator_mismatch_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    uint8_t other_prefix[2] = {0xEE, 0xFF};
    cs_reset_consumer_t consumers[1] = {
        {.discriminator = other_prefix, .discriminator_size = sizeof(other_prefix)}};
    item_set_last_reset_scope(&create, PROGRAM_TOKEN, consumers, 1);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// A reset scoped to the fill program does not cover a drain by PROGRAM_OTHER: both survive.
static void test_reset_scope_does_not_vouch_for_a_foreign_survivor(void) {
    printf("  test_reset_scope_does_not_vouch_for_a_foreign_survivor\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t drain;
    build_snapshot_chain(&snapshot, &fill, &drain, PROGRAM_OTHER);
    item_set_last_reset_scope(&snapshot, PROGRAM_TOKEN, NULL, 0);

    cs_instruction_result_t items[3] = {snapshot.result, fill.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    // The drain survives with a whole-balance leg, so the scope must also cover the drain.
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    // The drain still names the account it empties, so the movement keeps its screen.
    assert(items[2].resolved_ports[0].account == ACCT_JUNCTION);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// The same refusal when the scope lists the instructions it covers: the list names the
// fill, and the fill is not the side left moving a whole balance.
static void test_reset_scope_discriminator_does_not_vouch_for_a_foreign_survivor(void) {
    printf("  test_reset_scope_discriminator_does_not_vouch_for_a_foreign_survivor\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t drain;
    build_snapshot_chain(&snapshot, &fill, &drain, PROGRAM_OTHER);
    uint8_t fill_prefix[2] = {0xA1, 0xA2};
    cs_reset_consumer_t consumers[1] = {
        {.discriminator = fill_prefix, .discriminator_size = sizeof(fill_prefix)}};
    item_set_last_reset_scope(&snapshot, PROGRAM_TOKEN, consumers, 1);

    cs_instruction_result_t items[3] = {snapshot.result, fill.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// Both whole-balance legs inside the scope: the reset then vouches for everything the
// collapse leaves on screen, so it goes ahead.
static void test_reset_scope_vouches_for_both_legs_in_scope(void) {
    printf("  test_reset_scope_vouches_for_both_legs_in_scope\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t drain;
    build_snapshot_chain(&snapshot, &fill, &drain, PROGRAM_TOKEN);
    item_set_last_reset_scope(&snapshot, PROGRAM_TOKEN, NULL, 0);

    cs_instruction_result_t items[3] = {snapshot.result, fill.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    // The drain now names where the value came from, at the amount the fill declared.
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[2].resolved_ports[0].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);
}

// The ledger the create writes its snapshot to, and one it does not write.
static const uint8_t LEDGER_DECLARED[32] = {0x91};
static const uint8_t LEDGER_OTHER[32] = {0x92};

// Prefix of WRAP_DATA, which a witness consumer entry matches.
static uint8_t WRAP_PREFIX[2] = {0x11, 0x22};

// Slot of the ledger in the wrap's raw account list, after the junction.
static const uint8_t WRAP_LEDGER_SLOT = 1;

// The wrap chain with a witnessed scope: the create writes its snapshot to LEDGER_DECLARED,
// and the wrap lists the junction then `wrap_ledger` in its raw account list.
static void build_witness_chain(test_item_t *create,
                                test_item_t *transfer,
                                test_item_t *wrap,
                                const uint8_t *wrap_ledger,
                                cs_reset_consumer_t *consumers,
                                size_t consumer_count) {
    build_wrap_chain(create, transfer, wrap);
    item_set_last_reset_witness(create, PROGRAM_TOKEN, LEDGER_DECLARED, consumers, consumer_count);
    item_add_account(wrap, ACCT_JUNCTION);
    item_add_account(wrap, wrap_ledger);
}

// Run the witness chain and return whether the wrap survives, that is whether the collapse was
// refused.
static bool witness_chain_wrap_survives(const test_item_t *create,
                                        const test_item_t *transfer,
                                        const test_item_t *wrap) {
    cs_instruction_result_t items[3] = {create->result, transfer->result, wrap->result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
    return survivors[2];
}

// The wrap reads the ledger the create wrote, so the witnessed scope vouches for it.
static void test_reset_witness_same_ledger_admits(void) {
    printf("  test_reset_witness_same_ledger_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 1);
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == false);
}

// The wrap reads another ledger, which holds a snapshot this transaction did not take.
static void test_reset_witness_other_ledger_refused(void) {
    printf("  test_reset_witness_other_ledger_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_OTHER, consumers, 1);
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == true);
}

// A write to the ledger between the create and the wrap replaces the snapshot the wrap reads.
static void test_reset_witness_ledger_written_between_refused(void) {
    printf("  test_reset_witness_ledger_written_between_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 1);
    item_add_writable(&transfer, LEDGER_DECLARED);
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == true);
}

// A writable slot of unknown address between the create and the wrap can be the ledger. The
// same chain under a plain scope still collapses, so the witness alone refuses it.
static void test_reset_witness_unknown_write_between_refused(void) {
    printf("  test_reset_witness_unknown_write_between_refused\n");
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};

    mock_mem_reset();
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_scope(&create, PROGRAM_TOKEN, consumers, 1);
    transfer.result.writable_complete = false;
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == false);

    mock_mem_reset();
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 1);
    transfer.result.writable_complete = false;
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == true);
}

// An instruction between the create and the wrap names the ledger in an output port but does not
// list it as writable, so it cannot write the ledger.
static void test_reset_witness_port_without_writable_admits(void) {
    printf("  test_reset_witness_port_without_writable_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t writer;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 1);
    item_init(&writer);
    item_add_port(&writer, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_port(&writer, CS_PORT_DIRECTION_OUTPUT, LEDGER_DECLARED, AMT_100);

    cs_instruction_result_t items[4] = {create.result, writer.result, transfer.result, wrap.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[2] == true);
    assert(survivors[3] == false);
    assert(mock_mem_outstanding() == 0);
}

// The wrap's ledger slot holds an address the device could not resolve, which equals nothing.
static void test_reset_witness_unknown_consumer_ledger_refused(void) {
    printf("  test_reset_witness_unknown_consumer_ledger_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, NULL, consumers, 1);
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == true);
}

// The entry names a slot past the end of the wrap's account list.
static void test_reset_witness_consumer_slot_out_of_range_refused(void) {
    printf("  test_reset_witness_consumer_slot_out_of_range_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {
        {.discriminator = WRAP_PREFIX, .discriminator_size = 2, .consumer_account_index = 5}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 1);
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == true);
}

// The create's ledger address is unknown, so no slot of the wrap can equal it.
static void test_reset_witness_unknown_declared_ledger_refused(void) {
    printf("  test_reset_witness_unknown_declared_ledger_refused\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[1] = {{.discriminator = WRAP_PREFIX,
                                         .discriminator_size = 2,
                                         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 1);
    create.resolved_resets[0].witness_ledger_account = NULL;
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == true);
}

// The consumer entries are alternatives: the first reads the junction slot, the second the ledger
// slot, and the second one admits the wrap.
static void test_reset_witness_second_entry_admits(void) {
    printf("  test_reset_witness_second_entry_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    cs_reset_consumer_t consumers[2] = {
        {.discriminator = WRAP_PREFIX, .discriminator_size = 2, .consumer_account_index = 0},
        {.discriminator = WRAP_PREFIX,
         .discriminator_size = 2,
         .consumer_account_index = WRAP_LEDGER_SLOT}};
    build_witness_chain(&create, &transfer, &wrap, LEDGER_DECLARED, consumers, 2);
    assert(witness_chain_wrap_survives(&create, &transfer, &wrap) == false);
}

// The shape a scoped reset has to be suppressed in: one instruction both deposits into an
// account and declares what it then holds, so no later write stands between the declaration
// and the drain that empties the account.
//
//   deposit   in (source, 100)   -> out (junction, 100), reset(junction, 100)
//   drain     in (junction, all) -> out (dest, all)
//
// The deposit names the very figure its reset declares, which is what would let the drain's
// leg resolve to a number equal to the one facing it.
static void build_deposit_drain_chain(test_item_t *deposit,
                                      test_item_t *drain,
                                      const uint8_t *drain_program) {
    item_init(deposit);
    item_init(drain);

    item_add_port(deposit, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_reset(deposit, ACCT_JUNCTION, AMT_100);
    item_set_identity(deposit, PROGRAM_TOKEN, FILL_DATA, sizeof(FILL_DATA));

    item_add_balance_port(drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(drain, drain_program, DRAIN_DATA, sizeof(DRAIN_DATA));
}

// A scoped reset establishes no known balance, so the drain keeps a symbolic leg and the
// guard, the only reader of the scope, decides the junction. If the drain read the reset
// figure, the junction would be an exact relay and a scope on any program would collapse it.
static void test_scoped_reset_establishes_no_known_balance(void) {
    printf("  test_scoped_reset_establishes_no_known_balance\n");
    test_item_t deposit;
    test_item_t drain;

    // The scope names the depositing program, and another program empties the account.
    mock_mem_reset();
    build_deposit_drain_chain(&deposit, &drain, PROGRAM_OTHER);
    item_set_last_reset_scope(&deposit, PROGRAM_TOKEN, NULL, 0);

    cs_instruction_result_t out_of_scope[2] = {deposit.result, drain.result};
    bool out_of_scope_survivors[2] = {false, false};
    assert(cs_merge_engine_run(out_of_scope, 2, NULL, out_of_scope_survivors) == 0);
    assert(out_of_scope[1].resolved_ports[0].is_symbolic == true);
    assert(out_of_scope_survivors[0] == true);
    assert(out_of_scope_survivors[1] == true);
    // The drain keeps the screen naming the account it empties.
    assert(out_of_scope[1].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);

    // The scope names the program that drains: the leg stays symbolic and the guard lets the
    // collapse through. The reset stays in the safe-account set, but its figure is not read.
    mock_mem_reset();
    build_deposit_drain_chain(&deposit, &drain, PROGRAM_TOKEN);
    item_set_last_reset_scope(&deposit, PROGRAM_TOKEN, NULL, 0);

    cs_instruction_result_t in_scope[2] = {deposit.result, drain.result};
    bool in_scope_survivors[2] = {false, false};
    assert(cs_merge_engine_run(in_scope, 2, NULL, in_scope_survivors) == 0);
    assert(in_scope[1].resolved_ports[0].is_symbolic == true);
    assert(in_scope_survivors[0] == true);
    assert(in_scope_survivors[1] == false);
    // The deposit now names where the value ends up, at the amount it declared itself.
    assert(in_scope[0].resolved_ports[1].account == ACCT_DEST);
    assert(in_scope[0].resolved_ports[1].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);
}

// A scoped reset also ends what the device already knew about the account: the instruction
// ran and wrote it, and the figure the scope carries is no replacement for what it undid.
static void test_scoped_reset_drops_a_known_balance(void) {
    printf("  test_scoped_reset_drops_a_known_balance\n");
    test_item_t declaration;
    test_item_t ledger;
    test_item_t drain;

    // On its own the unscoped declaration is what a whole-balance leg resolves against.
    mock_mem_reset();
    item_init(&declaration);
    item_init(&drain);
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_100);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(&drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));

    cs_instruction_result_t unscoped[2] = {declaration.result, drain.result};
    bool unscoped_survivors[2] = {false, false};
    assert(cs_merge_engine_run(unscoped, 2, NULL, unscoped_survivors) == 0);
    assert(unscoped[1].resolved_ports[0].is_symbolic == false);
    assert(unscoped[1].resolved_ports[0].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);

    // A scoped reset between the two takes that figure away again.
    mock_mem_reset();
    item_init(&declaration);
    item_init(&ledger);
    item_init(&drain);
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_100);
    item_add_reset(&ledger, ACCT_JUNCTION, NULL);
    item_set_last_reset_scope(&ledger, PROGRAM_OTHER, NULL, 0);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(&drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));

    cs_instruction_result_t scoped[3] = {declaration.result, ledger.result, drain.result};
    bool scoped_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(scoped, 3, NULL, scoped_survivors) == 0);
    assert(scoped[2].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// Build a declaration, a writer and a drain, so what the writer does to the account between
// the two is the only thing deciding whether the drain's leg resolves.
//
//   declaration   reset(junction, 100), no port
//   writer        the caller's choice of how it touches the junction
//   drain         in (junction, all) -> out (dest, all)
static void build_declaration_writer_drain(test_item_t *declaration,
                                           test_item_t *writer,
                                           test_item_t *drain) {
    item_init(declaration);
    item_init(writer);
    item_init(drain);

    item_add_reset(declaration, ACCT_JUNCTION, AMT_100);

    item_add_balance_port(drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));
}

// A known balance is a claim about the chain, so a write ends it whether or not a port
// declares the movement. The raw writable list is the only complete record of what an
// instruction changes: the ports enumerate the movements worth showing a user, and a credit
// the descriptor never models would otherwise leave the figure standing.
static void test_undeclared_write_drops_a_known_balance(void) {
    printf("  test_undeclared_write_drops_a_known_balance\n");
    test_item_t declaration;
    test_item_t writer;
    test_item_t drain;

    // The writer only reads the account, so the figure survives it.
    mock_mem_reset();
    build_declaration_writer_drain(&declaration, &writer, &drain);
    item_add_account(&writer, ACCT_JUNCTION);

    cs_instruction_result_t read_only[3] = {declaration.result, writer.result, drain.result};
    bool read_only_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(read_only, 3, NULL, read_only_survivors) == 0);
    assert(read_only[2].resolved_ports[0].is_symbolic == false);
    assert(read_only[2].resolved_ports[0].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);

    // The same instruction listing the account writable declares no port on it, and the
    // figure does not survive that.
    mock_mem_reset();
    build_declaration_writer_drain(&declaration, &writer, &drain);
    item_add_account(&writer, ACCT_JUNCTION);
    item_add_writable(&writer, ACCT_JUNCTION);

    cs_instruction_result_t written[3] = {declaration.result, writer.result, drain.result};
    bool written_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(written, 3, NULL, written_survivors) == 0);
    assert(written[2].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);

    // A writable list the device could not complete could name the account, and nothing
    // here can prove otherwise.
    mock_mem_reset();
    build_declaration_writer_drain(&declaration, &writer, &drain);
    writer.result.writable_complete = false;

    cs_instruction_result_t incomplete[3] = {declaration.result, writer.result, drain.result};
    bool incomplete_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(incomplete, 3, NULL, incomplete_survivors) == 0);
    assert(incomplete[2].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// Resolution is keyed by domain and invalidation is not. A write is seen only as an account
// appearing in a raw writable list, which names no domain, so it ends what was known about
// every domain of the account. Keeping one and dropping the other would leave a stale token
// figure standing behind a lamport transfer, or the reverse.
static void test_a_write_drops_every_domain_of_the_account(void) {
    printf("  test_a_write_drops_every_domain_of_the_account\n");
    mock_mem_reset();

    test_item_t declaration;
    test_item_t writer;
    test_item_t drain;
    item_init(&declaration);
    item_init(&writer);
    item_init(&drain);
    // One account, two domains, each with a figure of its own.
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_100);
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_50);
    item_set_last_reset_token_domain(&declaration, MINT_X);
    item_add_writable(&writer, ACCT_JUNCTION);
    // Two whole-balance legs on the same account, one per domain.
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_port_value_kind(&drain, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&drain, 0, MINT_X);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_set_identity(&drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));

    cs_instruction_result_t items[3] = {declaration.result, writer.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(items[2].resolved_ports[2].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// An instruction's own reset lands after its own writes, so the one write a reset does
// excuse is the declarer's: a create names the account it creates in its writable list and
// still establishes the balance it declares on it.
static void test_declaring_instruction_write_keeps_its_own_reset(void) {
    printf("  test_declaring_instruction_write_keeps_its_own_reset\n");
    mock_mem_reset();

    test_item_t declaration;
    test_item_t drain;
    item_init(&declaration);
    item_init(&drain);
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_100);
    item_add_writable(&declaration, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(&drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));

    cs_instruction_result_t items[2] = {declaration.result, drain.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[1].resolved_ports[0].is_symbolic == false);
    assert(items[1].resolved_ports[0].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);
}

// A whole-balance leg adopting the folded figure takes the units that figure was measured
// in with it. Here a lamport fill is folded into a token drain: the drain shows the
// lamports the fill declared, said in lamports, rather than as that many token units.
static void test_adopted_amount_arrives_with_its_value_kind(void) {
    printf("  test_adopted_amount_arrives_with_its_value_kind\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t drain;
    build_snapshot_chain(&snapshot, &fill, &drain, PROGRAM_TOKEN);
    // The two legs meeting on the junction sit in different domains, so the snapshot states
    // both: what the account holds in tokens of wrapped SOL, and what it holds in lamports.
    // An ATA create knows both figures for the same reason.
    item_add_reset(&snapshot, ACCT_JUNCTION, NULL);
    item_set_last_reset_token_domain(&snapshot, MINT_WSOL);
    // The drain reads the account as a wrapped-SOL balance, which is the identity the
    // fill's lamport leg states, so the two still meet on the junction.
    item_set_port_value_kind(&drain, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_value_kind(&drain, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&drain, 0, MINT_WSOL);
    item_set_port_mint(&drain, 1, MINT_WSOL);

    cs_instruction_result_t items[3] = {snapshot.result, fill.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[2].resolved_ports[0].amount_le == AMT_100);
    assert(items[2].resolved_ports[0].value_kind == CS_VALUE_KIND_NATIVE);
    // The token identity travels with the same leg as the figure.
    assert(items[2].resolved_ports[0].token_kind == CS_TOKEN_KIND_NATIVE);
    assert(items[2].resolved_ports[0].mint == NULL);
    assert(mock_mem_outstanding() == 0);
}

// An unscoped reset changed the account itself, so it vouches for every program and the
// same collapse stands whoever drains the account.
static void test_unscoped_reset_vouches_for_both_legs(void) {
    printf("  test_unscoped_reset_vouches_for_both_legs\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t drain;
    build_snapshot_chain(&snapshot, &fill, &drain, PROGRAM_OTHER);

    cs_instruction_result_t items[3] = {snapshot.result, fill.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// REQUIRE_NATIVE_PRE_BALANCE_ZERO with no attested state: the device has no pre-balance to
// read, so the reset establishes nothing and the junction is not collapsed.
static void test_native_pre_balance_zero_without_attestation_refused(void) {
    printf("  test_native_pre_balance_zero_without_attestation_refused\n");
    mock_mem_reset();
    cs_token_account_cache_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_requires_zero_native_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// REQUIRE_NATIVE_PRE_BALANCE_ZERO with an attested zero excess: the reset applies.
static void test_native_pre_balance_zero_attested_admits(void) {
    printf("  test_native_pre_balance_zero_attested_admits\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 0) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_requires_zero_native_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// REQUIRE_NATIVE_PRE_BALANCE_ZERO contradicted by an attested non-zero excess: the
// account already held value the reset does not account for.
static void test_native_pre_balance_non_zero_refused(void) {
    printf("  test_native_pre_balance_non_zero_refused\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 7, 7) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_requires_zero_native_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The idempotent-create case for an account that does not exist yet: the reset requires a
// zero pre-balance, and the state attesting it carries neither mint nor owner because the
// account has neither on chain. The zero pre-balance is all the reset needs.
static void test_native_pre_balance_zero_without_mint_and_owner_admits(void) {
    printf("  test_native_pre_balance_zero_without_mint_and_owner_admits\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, NULL, NULL, 0, 0) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_requires_zero_native_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The pre-funded ATA: the address holds lamports someone sent ahead of its create, so the
// chain has no token state for it and its attested state names no mint. The lamports are
// still attested, and a SyncNative could wrap them, so the native reset does not apply.
static void test_native_pre_balance_non_zero_without_mint_refused(void) {
    printf("  test_native_pre_balance_non_zero_without_mint_refused\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, NULL, NULL, 0, 7) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_requires_zero_native_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The wrap chain with the junction leg moved into one mint's token domain, so what the
// guard has to be given is a claim about tokens rather than about lamports.
static void build_token_wrap_chain(test_item_t *create, test_item_t *transfer, test_item_t *wrap) {
    build_wrap_chain(create, transfer, wrap);
    item_set_port_value_kind(transfer, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(transfer, 1, MINT_X);
    item_set_port_value_kind(wrap, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(wrap, 0, MINT_X);
}

// REQUIRE_PRE_BALANCE_ZERO is the token domain's corroboration: it is the attested token
// balance that has to say the idempotent create found the account empty.
static void test_token_pre_balance_zero_attested_admits(void) {
    printf("  test_token_pre_balance_zero_attested_admits\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 7) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_token_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_token_domain(&create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// REQUIRE_PRE_BALANCE_ZERO with no attested state: the device has no token balance to read,
// so the reset establishes nothing and the junction is not collapsed.
static void test_token_pre_balance_zero_without_attestation_refused(void) {
    printf("  test_token_pre_balance_zero_without_attestation_refused\n");
    mock_mem_reset();
    cs_token_account_cache_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_token_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_token_domain(&create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// REQUIRE_PRE_BALANCE_ZERO contradicted by an attested non-zero token balance: the idempotent
// create found tokens the reset does not account for.
static void test_token_pre_balance_non_zero_refused(void) {
    printf("  test_token_pre_balance_non_zero_refused\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 7, 7) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_token_wrap_chain(&create, &transfer, &wrap);
    item_set_last_reset_token_domain(&create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The domains do not interact: a token account emptied of tokens still holds lamports, and
// an address may hold lamports before it is a token account at all. An attested zero
// therefore vouches for a leg in its own domain and for no other.
static void test_attested_zero_vouches_only_in_its_own_domain(void) {
    printf("  test_attested_zero_vouches_only_in_its_own_domain\n");
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;

    // Tokens attested empty, lamports not: the native leg is vouched for by nobody.
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 7) == 0);
    build_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t native_leg[3] = {create.result, transfer.result, wrap.result};
    bool native_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(native_leg, 3, NULL, native_survivors) == 0);
    assert(native_survivors[2] == true);
    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);

    // Lamports attested empty, tokens not: the same refusal the other way round.
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 7, 0) == 0);
    build_token_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t token_leg[3] = {create.result, transfer.result, wrap.result};
    bool token_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(token_leg, 3, NULL, token_survivors) == 0);
    assert(token_survivors[2] == true);
    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An attested zero pre-balance is itself a reset: the account held nothing before the
// transaction, so the junction collapses with no ACCOUNT_RESET declared at all. The create
// moves no value and lists no writable account, so nothing here looks like a depositor; an
// instruction writing the junction still needs a reset of its own to be excused.
static void test_attested_empty_account_admits_without_reset(void) {
    printf("  test_attested_empty_account_admits_without_reset\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 0) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The same attestation for an account that does not exist yet, so it carries neither mint
// nor owner: the zero pre-balance alone still vouches for the junction.
static void test_attested_empty_account_without_mint_and_owner_admits(void) {
    printf("  test_attested_empty_account_without_mint_and_owner_admits\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, NULL, NULL, 0, 0) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == false);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An attested non-zero pre-balance vouches for nothing on its own: the account already
// held value no instruction accounts for.
static void test_attested_non_empty_account_refused_without_reset(void) {
    printf("  test_attested_non_empty_account_refused_without_reset\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 7, 7) == 0);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[2] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An instruction depositing into the attested-empty account is still an unaccounted
// depositor: the attestation speaks for the account before the transaction, not after.
static void test_attested_empty_account_depositor_refused(void) {
    printf("  test_attested_empty_account_depositor_refused\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 0) == 0);

    test_item_t depositor;
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    item_init(&depositor);
    item_add_port(&depositor, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    build_wrap_chain(&create, &transfer, &wrap);
    item_clear_resets(&create);

    cs_instruction_result_t items[4] = {depositor.result,
                                        create.result,
                                        transfer.result,
                                        wrap.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[3] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An attested empty account is a balance the device knows before the first instruction runs,
// so a port draining it while nothing has written it yet reads as that zero.
static void test_attested_empty_account_seeds_known_zero_balance(void) {
    printf("  test_attested_empty_account_seeds_known_zero_balance\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, NULL, NULL, 0, 0) == 0);

    test_item_t drain;
    item_init(&drain);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_creation_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);

    cs_instruction_result_t items[1] = {drain.result};
    bool survivors[1] = {false};
    assert(cs_merge_engine_run(items, 1, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(items[0].resolved_ports[0].is_symbolic == false);
    assert(items[0].resolved_ports[0].amount_size == 8);
    assert(items[0].resolved_ports[0].amount_leaf_kind == IDL_KIND_U64);
    assert(memcmp(items[0].resolved_ports[0].amount_le, AMT_0, 8) == 0);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The same drain with nothing attesting the account: no balance is known for it, so what the
// port moves stays an amount the device cannot read.
static void test_drain_without_attestation_stays_symbolic(void) {
    printf("  test_drain_without_attestation_stays_symbolic\n");
    mock_mem_reset();
    cs_token_account_cache_reset();

    test_item_t drain;
    item_init(&drain);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_creation_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);

    cs_instruction_result_t items[1] = {drain.result};
    bool survivors[1] = {false};
    assert(cs_merge_engine_run(items, 1, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(items[0].resolved_ports[0].is_symbolic == true);

    assert(mock_mem_outstanding() == 0);
}

// An earlier instruction outside the chain fed the junction through a declared
// output port: the reset no longer accounts for everything the account holds.
static void test_unaccounted_depositor_port_refused(void) {
    printf("  test_unaccounted_depositor_port_refused\n");
    mock_mem_reset();

    test_item_t depositor;
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    item_init(&depositor);
    item_add_port(&depositor, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_mint(&depositor, 0, MINT_X);
    build_wrap_chain(&create, &transfer, &wrap);

    cs_instruction_result_t items[4] = {depositor.result,
                                        create.result,
                                        transfer.result,
                                        wrap.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[3] == true);
    assert(mock_mem_outstanding() == 0);
}

// The same shape where the earlier instruction only declares the junction coming
// into existence: it moves no value, so the collapse stands.
static void test_zero_amount_port_is_not_a_depositor(void) {
    printf("  test_zero_amount_port_is_not_a_depositor\n");
    mock_mem_reset();

    test_item_t placeholder;
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    item_init(&placeholder);
    item_add_creation_port(&placeholder, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    build_wrap_chain(&create, &transfer, &wrap);

    cs_instruction_result_t items[4] = {placeholder.result,
                                        create.result,
                                        transfer.result,
                                        wrap.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[3] == false);
    assert(mock_mem_outstanding() == 0);
}

// An earlier instruction lists the junction as writable without declaring any port
// for it: an undeclared write is still a write.
static void test_unaccounted_depositor_writable_refused(void) {
    printf("  test_unaccounted_depositor_writable_refused\n");
    mock_mem_reset();

    test_item_t toucher;
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    item_init(&toucher);
    item_add_writable(&toucher, ACCT_JUNCTION);
    build_wrap_chain(&create, &transfer, &wrap);

    cs_instruction_result_t items[4] = {toucher.result,
                                        create.result,
                                        transfer.result,
                                        wrap.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[3] == true);
    assert(mock_mem_outstanding() == 0);
}

// An earlier instruction whose writable accounts could not all be resolved cannot
// be ruled out as a depositor.
static void test_incomplete_writable_list_refused(void) {
    printf("  test_incomplete_writable_list_refused\n");
    mock_mem_reset();

    test_item_t unresolved;
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    item_init(&unresolved);
    unresolved.result.writable_complete = false;
    build_wrap_chain(&create, &transfer, &wrap);

    cs_instruction_result_t items[4] = {unresolved.result,
                                        create.result,
                                        transfer.result,
                                        wrap.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[3] == true);
    assert(mock_mem_outstanding() == 0);
}

// An instruction between the two ends of a chain that touches the junction stops the scan,
// even when the device declined to merge with it. Here the reset is scoped to the program of
// the interloper and only the producer has a whole-balance leg, so no reset covers that leg
// and the junction is declined. The scan must still stop at the interloper, because the guard
// only reaches the instructions before the consumed one.
//
//   create       out (junction, 0) + reset(junction) scoped to the interloper's program
//   producer     in (source, MINT_X, 100) -> out (junction, MINT_Y, all)
//   interloper   in (junction, MINT_Y, 100) -> out (other, MINT_Y, 100)
//   consumer     in (junction, MINT_Y, 100) -> out (dest, MINT_Z, 100)
//
// The producer and the consumer both change the form of value, so the roles fall to
// the rule default and the producer is the side folded away. The interloper does not,
// so the producer survives its own pairing and holds the leg in both of them.
static void test_declined_junction_stops_the_scan(void) {
    printf("  test_declined_junction_stops_the_scan\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t producer;
    test_item_t interloper;
    test_item_t consumer;
    item_init(&create);
    item_init(&producer);
    item_init(&interloper);
    item_init(&consumer);

    item_add_creation_port(&create, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_reset(&create, ACCT_JUNCTION, NULL);
    item_set_last_reset_scope(&create, PROGRAM_OTHER, NULL, 0);

    item_add_port(&producer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_balance_port(&producer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_set_port_mint(&producer, 0, MINT_X);
    item_set_port_mint(&producer, 1, MINT_Y);
    item_set_identity(&producer, PROGRAM_TOKEN, WRAP_DATA, sizeof(WRAP_DATA));

    item_add_port(&interloper, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&interloper, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_set_port_mint(&interloper, 0, MINT_Y);
    item_set_port_mint(&interloper, 1, MINT_Y);
    item_set_identity(&interloper, PROGRAM_OTHER, WRAP_DATA, sizeof(WRAP_DATA));

    item_add_port(&consumer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&consumer, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_mint(&consumer, 0, MINT_Y);
    item_set_port_mint(&consumer, 1, MINT_Z);
    item_set_identity(&consumer, PROGRAM_OTHER, WRAP_DATA, sizeof(WRAP_DATA));

    cs_instruction_result_t items[4] = {create.result,
                                        producer.result,
                                        interloper.result,
                                        consumer.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);

    // The producer must keep its own screen: the interloper stands between it and the
    // consumer, so the consumer cannot claim to carry the producer's value.
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(survivors[3] == true);
    // Nothing was propagated onto the consumer either.
    assert(items[3].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// A reset states the balance after its own instruction, so one that declares the account empty
// after a whole-balance drain does not cover that drain. A collapse would show the deposited
// amount as the whole movement, but the drain also takes what the account already held.
static void test_reset_after_the_junction_refused(void) {
    printf("  test_reset_after_the_junction_refused\n");
    mock_mem_reset();

    test_item_t producer;
    test_item_t drain;
    test_item_t closer;
    item_init(&producer);
    item_init(&drain);
    item_init(&closer);

    item_add_port(&producer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&producer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);

    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER);

    item_add_reset(&closer, ACCT_JUNCTION, NULL);

    cs_instruction_result_t items[3] = {producer.result, drain.result, closer.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    // The deposit still names the account it fed, not the drain's destination.
    assert(items[0].resolved_ports[1].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// The same three instructions with the reset declared before the deposit: now it does
// establish what the account held when the chain started, and the drain collapses.
static void test_reset_before_the_junction_admits(void) {
    printf("  test_reset_before_the_junction_admits\n");
    mock_mem_reset();

    test_item_t opener;
    test_item_t producer;
    test_item_t drain;
    item_init(&opener);
    item_init(&producer);
    item_init(&drain);

    item_add_reset(&opener, ACCT_JUNCTION, NULL);

    item_add_port(&producer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&producer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);

    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER);

    cs_instruction_result_t items[3] = {opener.result, producer.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == false);
    // The deposit now carries the drain's destination.
    assert(items[1].resolved_ports[1].account == ACCT_OTHER);
    assert(mock_mem_outstanding() == 0);
}

// An instruction drains an account whole, hands a stated amount on, and declares the drained
// account empty afterwards. That reset holds once the drain has read the balance, so it
// cannot bound what was read, and the withdrawal must not show 100 leaving that account.
static void test_own_reset_does_not_vouch_for_its_own_drain(void) {
    printf("  test_own_reset_does_not_vouch_for_its_own_drain\n");
    mock_mem_reset();

    test_item_t sweep;
    test_item_t withdraw;
    item_init(&sweep);
    item_init(&withdraw);

    item_add_balance_port(&sweep, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE);
    item_add_port(&sweep, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_reset(&sweep, ACCT_SOURCE, NULL);

    item_add_port(&withdraw, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&withdraw, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {sweep.result, withdraw.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(items[0].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[0].resolved_ports[0].is_symbolic == true);
    assert(items[1].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// The upstream participant declares the junction reset, and the downstream one drains the
// junction whole. The reset holds before the drain reads the junction, so it vouches for it.
static void test_upstream_reset_vouches_for_downstream_drain(void) {
    printf("  test_upstream_reset_vouches_for_downstream_drain\n");
    mock_mem_reset();

    test_item_t fill;
    test_item_t drain;
    item_init(&fill);
    item_init(&drain);

    item_add_port(&fill, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&fill, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_reset(&fill, ACCT_JUNCTION, NULL);
    item_set_last_reset_scope(&fill, PROGRAM_OTHER, NULL, 0);

    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(&drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));

    cs_instruction_result_t items[2] = {fill.result, drain.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
    assert(items[0].resolved_ports[1].account == ACCT_DEST);
    assert(mock_mem_outstanding() == 0);
}

// ---- Unbounded symbolic fill ------------------------------------------------

// An upstream instruction fills the junction by an amount nobody states, and a downstream
// one takes a fixed amount back out. Dropping the fill would stamp its source account onto
// the withdrawal's figure, stating 100 about a movement of that account's whole balance.
// The reset bounds a drain of the junction, never a fill of it, so the collapse is refused.
static void test_unbounded_symbolic_fill_refused(void) {
    printf("  test_unbounded_symbolic_fill_refused\n");
    mock_mem_reset();

    test_item_t opener;
    test_item_t sweep;
    test_item_t withdraw;
    item_init(&opener);
    item_init(&sweep);
    item_init(&withdraw);

    item_add_reset(&opener, ACCT_JUNCTION, NULL);

    item_add_balance_port(&sweep, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE);
    item_add_balance_port(&sweep, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);

    item_add_port(&withdraw, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&withdraw, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {opener.result, sweep.result, withdraw.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    // The sweep keeps its own leg, still draining a balance the device cannot read.
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[1].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// The same shape once a reset vouches for the drained account too: the sweep reads a
// balance the transaction states, so nothing about the collapse is unbounded.
static void test_unbounded_symbolic_fill_vouched_far_side_collapses(void) {
    printf("  test_unbounded_symbolic_fill_vouched_far_side_collapses\n");
    mock_mem_reset();

    test_item_t opener;
    test_item_t sweep;
    test_item_t withdraw;
    item_init(&opener);
    item_init(&sweep);
    item_init(&withdraw);

    item_add_reset(&opener, ACCT_JUNCTION, NULL);
    item_add_reset(&opener, ACCT_SOURCE, NULL);

    item_add_balance_port(&sweep, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE);
    item_add_balance_port(&sweep, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);

    item_add_port(&withdraw, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&withdraw, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {opener.result, sweep.result, withdraw.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    // The withdrawal names the account the sweep drained, at the balance the reset
    // established for it rather than at a figure the sweep never stated.
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[2].resolved_ports[0].is_symbolic == false);
    assert(mock_mem_outstanding() == 0);
}

// A consumed upstream instruction that names its far-side amount is unaffected: the check
// only asks about a leg the device cannot read. Both figures stay on the review, so a
// discrepancy between what entered and what left remains visible.
static void test_numeric_far_side_collapses(void) {
    printf("  test_numeric_far_side_collapses\n");
    mock_mem_reset();

    test_item_t opener;
    test_item_t sweep;
    test_item_t withdraw;
    item_init(&opener);
    item_init(&sweep);
    item_init(&withdraw);

    item_add_reset(&opener, ACCT_JUNCTION, NULL);

    item_add_port(&sweep, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_balance_port(&sweep, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);

    item_add_port(&withdraw, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&withdraw, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {opener.result, sweep.result, withdraw.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(items[2].resolved_ports[0].amount_le == AMT_50);
    assert(items[2].resolved_ports[1].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);
}

// ---- Unbounded symbolic propagation over an exact relay ---------------------

// A wrap of a stated amount, and an instruction that takes that same amount off the
// junction and hands the junction's whole balance on. The wrap crosses native value into
// token form, so it survives over a counterpart that only relays.
static void build_exact_relay_far_side_chain(test_item_t *wrap,
                                             test_item_t *forward,
                                             bool far_side_symbolic) {
    item_init(wrap);
    item_init(forward);

    item_add_port(wrap, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(wrap, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_value_kind(wrap, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(wrap, 1, MINT_X);

    item_add_port(forward, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    if (far_side_symbolic) {
        item_add_balance_port(forward, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    } else {
        item_add_port(forward, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    }
    item_set_port_value_kind(forward, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(forward, 0, MINT_X);
    item_set_port_value_kind(forward, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(forward, 1, MINT_X);
}

// The junction legs agree on a number, but the collapse also points the wrap output at the
// far leg of the forward, which moves a whole balance that no reset covers. The review would
// show one wrap screen with a stated amount while the whole junction balance leaves for
// another account with no screen.
static void test_exact_relay_symbolic_far_side_refused(void) {
    printf("  test_exact_relay_symbolic_far_side_refused\n");
    mock_mem_reset();

    test_item_t wrap;
    test_item_t forward;
    build_exact_relay_far_side_chain(&wrap, &forward, true);

    cs_instruction_result_t items[2] = {wrap.result, forward.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    // The wrap still names its own destination at its own figure, so nothing adopted the
    // unbounded leg, and the forward keeps the screen that states it.
    assert(items[0].resolved_ports[1].account == ACCT_JUNCTION);
    assert(items[0].resolved_ports[1].is_symbolic == false);
    assert(items[1].resolved_ports[1].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// The same shape once a reset vouches for the junction in the token domain the legs move
// in. What bounds a leg fed by the junction is the junction, not the account it delivers
// to: with the junction reset and this chain its only depositor, it holds exactly what the
// wrap put there, so handing all of it on moves exactly that much.
static void test_exact_relay_symbolic_far_side_vouched_collapses(void) {
    printf("  test_exact_relay_symbolic_far_side_vouched_collapses\n");
    mock_mem_reset();

    test_item_t opener;
    test_item_t wrap;
    test_item_t forward;
    item_init(&opener);
    build_exact_relay_far_side_chain(&wrap, &forward, true);
    item_add_reset(&opener, ACCT_JUNCTION, NULL);
    item_set_last_reset_token_domain(&opener, MINT_X);

    cs_instruction_result_t items[3] = {opener.result, wrap.result, forward.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == true);
    assert(survivors[2] == false);
    // The wrap now names the account the forward delivered to, at the whole balance the
    // forward stated rather than at a figure the reset makes redundant.
    assert(items[1].resolved_ports[1].account == ACCT_DEST);
    assert(items[1].resolved_ports[1].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// The ordinary exact relay, where the far leg names a number: the far-side check collects
// nothing, no reset is needed, and the collapse still carries the far account and its
// figure onto the survivor.
static void test_exact_relay_numeric_far_side_collapses(void) {
    printf("  test_exact_relay_numeric_far_side_collapses\n");
    mock_mem_reset();

    test_item_t wrap;
    test_item_t forward;
    build_exact_relay_far_side_chain(&wrap, &forward, false);

    cs_instruction_result_t items[2] = {wrap.result, forward.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
    assert(items[0].resolved_ports[1].account == ACCT_DEST);
    assert(items[0].resolved_ports[1].amount_le == AMT_100);
    assert(items[0].resolved_ports[1].is_symbolic == false);
    assert(mock_mem_outstanding() == 0);
}

// ---- A folded instruction still executes ------------------------------------

// Two chains that share no account, where one of them writes the other's junction without
// declaring a port for it.
//
//   absorber    in (other, 100)     -> out (side, 100)
//   fill        in (source, 100)    -> out (junction, 100)
//   interloper  in (side, 100)      -> out (far, 100), writes the junction
//   consumer    in (junction, 100)  -> out (dest, 100)
//
// The absorber and the interloper meet on the side account and collapse, which is
// legitimate and about nothing the fill or the consumer touch. `absorber_transforms`
// decides which of the two keeps its screen and so which is folded away; the interloper's
// write of the junction is the same either way.
static void build_folded_interloper_chain(test_item_t *absorber,
                                          test_item_t *fill,
                                          test_item_t *interloper,
                                          test_item_t *consumer,
                                          bool absorber_transforms) {
    item_init(absorber);
    item_init(fill);
    item_init(interloper);
    item_init(consumer);

    item_add_port(absorber, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_port(absorber, CS_PORT_DIRECTION_OUTPUT, ACCT_SIDE, AMT_100);

    item_add_port(fill, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(fill, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);

    item_add_port(interloper, CS_PORT_DIRECTION_INPUT, ACCT_SIDE, AMT_100);
    item_add_port(interloper, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_100);
    // The undeclared write the depositor check exists to catch: the junction is in the raw
    // list with no value-flow port naming it.
    item_add_writable(interloper, ACCT_JUNCTION);

    item_add_port(consumer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(consumer, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    // Crossing lamports into token form is what makes the absorber the reason its own
    // chain exists, so it outranks a counterpart that only relays. The side junction has to
    // agree on the token, so the interloper's legs move the same form.
    if (absorber_transforms) {
        item_set_port_value_kind(absorber, 1, CS_VALUE_KIND_SPL_TOKEN);
        item_set_port_mint(absorber, 1, MINT_X);
        item_set_port_value_kind(interloper, 0, CS_VALUE_KIND_SPL_TOKEN);
        item_set_port_mint(interloper, 0, MINT_X);
        item_set_port_value_kind(interloper, 1, CS_VALUE_KIND_SPL_TOKEN);
        item_set_port_mint(interloper, 1, MINT_X);
    }
}

// The fill and the consumer meet on numbers, so the junction guard collects nothing and the
// scan's overlap stop is the only mechanism looking at the span between them. The
// interloper is in that span, folded away by the side-account collapse, and it writes the
// junction: it has to stop the scan exactly as an unfolded instruction would.
static void test_folded_instruction_still_stops_the_scan(void) {
    printf("  test_folded_instruction_still_stops_the_scan\n");
    mock_mem_reset();

    test_item_t absorber;
    test_item_t fill;
    test_item_t interloper;
    test_item_t consumer;
    build_folded_interloper_chain(&absorber, &fill, &interloper, &consumer, true);

    cs_instruction_result_t items[4] = {absorber.result,
                                        fill.result,
                                        interloper.result,
                                        consumer.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    // The side-account collapse is untouched, and the junction collapse is refused.
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == false);
    assert(survivors[3] == true);
    // The consumer still states the account it drains, rather than the fill's source.
    assert(items[3].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// The same four instructions with the same effects, where the absorber relays instead of
// converting. That decides only which side of the side-account collapse keeps its screen,
// so the junction verdict must not move with it.
static void test_folding_choice_does_not_change_the_junction_verdict(void) {
    printf("  test_folding_choice_does_not_change_the_junction_verdict\n");
    mock_mem_reset();

    test_item_t absorber;
    test_item_t fill;
    test_item_t interloper;
    test_item_t consumer;
    build_folded_interloper_chain(&absorber, &fill, &interloper, &consumer, false);

    cs_instruction_result_t items[4] = {absorber.result,
                                        fill.result,
                                        interloper.result,
                                        consumer.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    // The relay is the side folded away this time, and the fill and the consumer keep the
    // screens they kept before.
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(survivors[3] == true);
    assert(items[3].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// A chain whose consumed leg runs first, so the surviving whole-balance leg reads the
// account two instructions later.
//
//   snapshot    reset(junction), reset(source) scoped to the fill's program
//   fill        in (source, all)   -> out (junction, all)
//   interloper  writes the source, declares no port
//   drain       in (junction, all) -> out (dest, all)
//
// The fill is the consumed leg and the drain survives, so the collapse stamps the source
// account onto the drain's screen: the source is guarded too. The scoped reset vouches for
// it without resolving what it holds, which is what keeps the fill's leg symbolic.
static void build_late_survivor_chain(test_item_t *snapshot,
                                      test_item_t *fill,
                                      test_item_t *interloper,
                                      test_item_t *drain) {
    item_init(snapshot);
    item_init(fill);
    item_init(interloper);
    item_init(drain);

    item_add_reset(snapshot, ACCT_JUNCTION, NULL);
    item_add_reset(snapshot, ACCT_SOURCE, NULL);
    item_set_last_reset_scope(snapshot, PROGRAM_TOKEN, NULL, 0);
    item_add_writable(snapshot, ACCT_JUNCTION);
    item_add_writable(snapshot, ACCT_SOURCE);

    item_add_balance_port(fill, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE);
    item_add_balance_port(fill, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_set_identity(fill, PROGRAM_TOKEN, FILL_DATA, sizeof(FILL_DATA));

    // It writes the source, not the junction, so the scan's overlap stop never looks at it:
    // the fill's only output is the junction.
    item_add_writable(interloper, ACCT_SOURCE);

    item_add_balance_port(drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_identity(drain, PROGRAM_TOKEN, DRAIN_DATA, sizeof(DRAIN_DATA));
}

// With nothing between the two legs, both resets hold and the chain collapses.
static void test_late_survivor_chain_collapses(void) {
    printf("  test_late_survivor_chain_collapses\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t interloper;
    test_item_t drain;
    build_late_survivor_chain(&snapshot, &fill, &interloper, &drain);

    cs_instruction_result_t items[3] = {snapshot.result, fill.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    // The drain took the fill's source leg onto its own screen.
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// The same chain with the interloper between the two legs. It deposits into the source
// account after the reset that vouches for it and before the drain adopts it, so the
// figure the collapse would put on screen is not what leaves the account.
static void test_depositor_between_the_two_legs_refused(void) {
    printf("  test_depositor_between_the_two_legs_refused\n");
    mock_mem_reset();

    test_item_t snapshot;
    test_item_t fill;
    test_item_t interloper;
    test_item_t drain;
    build_late_survivor_chain(&snapshot, &fill, &interloper, &drain);

    cs_instruction_result_t items[4] = {snapshot.result,
                                        fill.result,
                                        interloper.result,
                                        drain.result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, NULL, survivors) == 0);
    assert(survivors[1] == true);
    assert(survivors[3] == true);
    // The drain still names the account it drains, and its own leg stays symbolic.
    assert(items[3].resolved_ports[0].account == ACCT_JUNCTION);
    assert(items[3].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// ---- Known balances ---------------------------------------------------------

// A reset states what the account holds, so the next instruction draining it moves
// a known amount: the junction is numeric and collapses as an exact relay, with no
// trust placed in the guard at all.
static void test_reset_makes_a_drain_concrete(void) {
    printf("  test_reset_makes_a_drain_concrete\n");
    mock_mem_reset();

    test_item_t deposit;
    test_item_t drain;
    item_init(&deposit);
    item_init(&drain);
    item_add_port(&deposit, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_reset(&deposit, ACCT_JUNCTION, AMT_100);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {deposit.result, drain.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    // The drain's input leg resolved to the reset amount, then took on the origin.
    assert(items[1].resolved_ports[0].is_symbolic == false);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(mock_mem_outstanding() == 0);
}

// An instruction writing the account between the reset and the drain invalidates
// the known balance: the drain moves an amount the device can no longer name.
static void test_intervening_write_invalidates_a_known_balance(void) {
    printf("  test_intervening_write_invalidates_a_known_balance\n");
    mock_mem_reset();

    test_item_t deposit;
    test_item_t writer;
    test_item_t drain;
    item_init(&deposit);
    item_init(&writer);
    item_init(&drain);
    item_add_port(&deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_reset(&deposit, ACCT_JUNCTION, AMT_100);
    item_add_port(&writer, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_add_port(&writer, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {deposit.result, writer.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// A reset carrying no RESET_VALUE states the account is emptied, and a drain of an
// empty account moves nothing.
static void test_absent_reset_value_reads_as_zero(void) {
    printf("  test_absent_reset_value_reads_as_zero\n");
    mock_mem_reset();

    test_item_t close;
    test_item_t drain;
    item_init(&close);
    item_init(&drain);
    item_add_creation_port(&close, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE);
    item_add_creation_port(&close, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_reset(&close, ACCT_JUNCTION, NULL);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_creation_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);

    cs_instruction_result_t items[2] = {close.result, drain.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    // Zero on both sides of the junction is an exact relay, not a symbolic one.
    assert(items[1].resolved_ports[0].is_symbolic == false);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// ---- Creation-marker survivor guard ----------------------------------------

// The shape of an idempotent create followed by a close of the account it created:
//
//   create   out (junction, 0, no token) + reset(junction)
//   close    in (junction, all) -> out (destination, all)
//
// The create declares nothing but the account coming into existence, so the leg it faces
// the junction with carries neither a figure nor a token. The close is the only side that
// names where the balance goes; the tests below add its rule on that destination where
// they need it.
static void build_create_then_close(test_item_t *create,
                                    test_item_t *close,
                                    const uint8_t *destination) {
    item_init(create);
    item_init(close);

    item_add_creation_port(create, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_reset(create, ACCT_JUNCTION, NULL);
    item_add_writable(create, ACCT_JUNCTION);

    item_add_balance_port(close, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(close, CS_PORT_DIRECTION_OUTPUT, destination);
    item_set_identity(close, PROGRAM_TOKEN, DRAIN_DATA, sizeof(DRAIN_DATA));
}

// The reset states the created account is empty, so both sides of the junction name zero
// and the pair classifies as an exact relay. It still must not collapse: the create would
// survive on a leg whose only field means the account created, and the collapse would
// point that field at the close's destination.
static void test_creation_marker_does_not_survive_an_exact_relay(void) {
    printf("  test_creation_marker_does_not_survive_an_exact_relay\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t close;
    build_create_then_close(&create, &close, ACCT_DEST);

    cs_instruction_result_t items[2] = {create.result, close.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);

    // Nothing was propagated: the create's leg still names the account it created.
    assert(items[0].resolved_ports[0].account == ACCT_JUNCTION);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// The same pair over a symbolic junction. A scoped reset vouches for the account without
// establishing a balance, so the close's leg stays a whole balance and the symbolic-junction
// guard is satisfied. The creation marker is the only thing left to refuse the collapse.
static void test_creation_marker_does_not_survive_a_symbolic_junction(void) {
    printf("  test_creation_marker_does_not_survive_a_symbolic_junction\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t close;
    build_create_then_close(&create, &close, ACCT_DEST);
    item_set_last_reset_scope(&create, PROGRAM_TOKEN, NULL, 0);

    cs_instruction_result_t items[2] = {create.result, close.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);

    assert(items[1].resolved_ports[0].is_symbolic == true);
    assert(items[0].resolved_ports[0].account == ACCT_JUNCTION);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// The attack the refusal stops. The close sends the whole balance to a third party, and its
// own rule hides it only when the destination is the device user. Folding it into the create
// is what stopped that rule from ever being asked.
static void test_close_to_a_third_party_keeps_its_screen(void) {
    printf("  test_close_to_a_third_party_keeps_its_screen\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t close;
    build_create_then_close(&create, &close, ACCT_DEST);
    item_add_hide_rule(&close, 0, CS_HIDE_CONDITION_IS_SIGNER, ACCT_DEST);

    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    cs_instruction_result_t items[2] = {create.result, close.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);

    assert(survivors[1] == true);
    assert(items[1].resolved_ports[1].account == ACCT_DEST);
    assert(mock_mem_outstanding() == 0);
}

// The legitimate twin of the case above: refusing the junction costs no display quality. An
// unwrap back to the device user's own address stays off the review, hidden by the close's
// own destination rule rather than by the collapse.
static void test_close_to_the_device_signer_still_hides(void) {
    printf("  test_close_to_the_device_signer_still_hides\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t close;
    build_create_then_close(&create, &close, SIGNER_DEVICE);
    item_add_hide_rule(&close, 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);

    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    cs_instruction_result_t items[2] = {create.result, close.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);

    assert(survivors[1] == false);
    assert(mock_mem_outstanding() == 0);
}

// The attested zero describes the account before the transaction. A deposit earlier in the
// transaction makes it stale, so the idempotent create's reset establishes no balance.
static void test_pre_balance_zero_reset_after_a_deposit_establishes_nothing(void) {
    printf("  test_pre_balance_zero_reset_after_a_deposit_establishes_nothing\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 0) == 0);

    test_item_t deposit;
    test_item_t create;
    test_item_t close;
    item_init(&deposit);
    item_add_port(&deposit, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_value_kind(&deposit, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&deposit, 0, MINT_X);
    item_set_port_value_kind(&deposit, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&deposit, 1, MINT_X);
    item_add_writable(&deposit, ACCT_JUNCTION);
    build_create_then_close(&create, &close, ACCT_DEST);
    item_set_last_reset_token_domain(&create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&create);
    item_set_port_value_kind(&close, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&close, 0, MINT_X);
    item_set_port_value_kind(&close, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&close, 1, MINT_X);

    cs_instruction_result_t items[3] = {deposit.result, create.result, close.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(survivors[2] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The native-domain twin: a lamport deposit before the create makes the attested zero excess
// stale.
static void test_native_pre_balance_zero_reset_after_a_deposit_establishes_nothing(void) {
    printf("  test_native_pre_balance_zero_reset_after_a_deposit_establishes_nothing\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, NULL, NULL, 0, 0) == 0);

    test_item_t deposit;
    test_item_t create;
    test_item_t close;
    item_init(&deposit);
    item_add_port(&deposit, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_writable(&deposit, ACCT_JUNCTION);
    build_create_then_close(&create, &close, ACCT_DEST);
    item_set_last_reset_requires_zero_native_pre_balance(&create);

    cs_instruction_result_t items[3] = {deposit.result, create.result, close.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(survivors[2] == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// A second idempotent create of the same account finds the zero the first one established,
// so its own reset still holds.
static void test_repeated_idempotent_create_keeps_a_known_zero(void) {
    printf("  test_repeated_idempotent_create_keeps_a_known_zero\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, MINT_X, ACCT_SOURCE, 0, 0) == 0);

    test_item_t first_create;
    test_item_t create;
    test_item_t close;
    item_init(&first_create);
    item_add_creation_port(&first_create, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_reset(&first_create, ACCT_JUNCTION, NULL);
    item_set_last_reset_token_domain(&first_create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&first_create);
    item_add_writable(&first_create, ACCT_JUNCTION);
    build_create_then_close(&create, &close, ACCT_DEST);
    item_set_last_reset_token_domain(&create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&create);
    item_set_port_value_kind(&close, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&close, 0, MINT_X);
    item_set_port_value_kind(&close, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&close, 1, MINT_X);

    cs_instruction_result_t items[3] = {first_create.result, create.result, close.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == false);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An attestation naming no mint seeds no token balance, so only the absence of an earlier
// deposit lets the idempotent create's reset hold.
static void test_mintless_attestation_after_a_deposit_establishes_nothing(void) {
    printf("  test_mintless_attestation_after_a_deposit_establishes_nothing\n");
    mock_mem_reset();
    cs_token_account_cache_reset();
    assert(cs_token_account_cache_add(ACCT_JUNCTION, NULL, NULL, 0, 0) == 0);

    test_item_t deposit;
    test_item_t create;
    test_item_t close;
    item_init(&deposit);
    item_add_port(&deposit, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_value_kind(&deposit, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&deposit, 0, MINT_X);
    item_set_port_value_kind(&deposit, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&deposit, 1, MINT_X);
    item_add_writable(&deposit, ACCT_JUNCTION);
    build_create_then_close(&create, &close, ACCT_DEST);
    item_set_last_reset_token_domain(&create, MINT_X);
    item_set_last_reset_requires_zero_pre_balance(&create);
    item_set_port_value_kind(&close, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&close, 0, MINT_X);
    item_set_port_value_kind(&close, 1, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&close, 1, MINT_X);

    cs_instruction_result_t items[3] = {deposit.result, create.result, close.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);

    cs_token_account_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// One instruction resetting two domains of the account it writes establishes both.
static void test_both_resets_of_one_instruction_hold(void) {
    printf("  test_both_resets_of_one_instruction_hold\n");
    mock_mem_reset();

    test_item_t declaration;
    test_item_t drain;
    item_init(&declaration);
    item_init(&drain);
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_100);
    item_add_reset(&declaration, ACCT_JUNCTION, AMT_50);
    item_set_last_reset_token_domain(&declaration, MINT_X);
    item_add_writable(&declaration, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST);
    item_set_port_value_kind(&drain, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&drain, 0, MINT_X);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_set_identity(&drain, PROGRAM_OTHER, DRAIN_DATA, sizeof(DRAIN_DATA));

    cs_instruction_result_t items[2] = {declaration.result, drain.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[1].resolved_ports[0].is_symbolic == false);
    assert(items[1].resolved_ports[2].is_symbolic == false);
    assert(mock_mem_outstanding() == 0);
}

// A reset whose corroboration fails still comes from an instruction that ran on the account,
// so the balance an earlier reset established ends there.
static void test_inapplicable_reset_drops_a_known_balance(void) {
    printf("  test_inapplicable_reset_drops_a_known_balance\n");
    mock_mem_reset();

    test_item_t first_reset;
    test_item_t failed_reset;
    test_item_t drain;
    item_init(&first_reset);
    item_init(&failed_reset);
    item_init(&drain);
    item_add_reset(&first_reset, ACCT_JUNCTION, AMT_100);
    item_add_reset(&failed_reset, ACCT_JUNCTION, NULL);
    item_set_last_reset_requires_zero_native_pre_balance(&failed_reset);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {first_reset.result, failed_reset.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// A reset the device cannot place in a domain still comes from an instruction that ran on the
// account, so the balance an earlier reset established ends there.
static void test_reset_without_domain_drops_a_known_balance(void) {
    printf("  test_reset_without_domain_drops_a_known_balance\n");
    mock_mem_reset();

    test_item_t first_reset;
    test_item_t unplaced_reset;
    test_item_t drain;
    item_init(&first_reset);
    item_init(&unplaced_reset);
    item_init(&drain);
    item_add_reset(&first_reset, ACCT_JUNCTION, AMT_0);
    item_add_reset(&unplaced_reset, ACCT_JUNCTION, NULL);
    item_set_last_reset_token_domain(&unplaced_reset, NULL);
    item_add_balance_port(&drain, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_port(&drain, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {first_reset.result, unplaced_reset.result, drain.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(items[2].resolved_ports[0].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// An output port filling an account cannot be predicted from a reset: what lands
// there is decided by the instruction, not by the balance before it.
static void test_output_balance_port_stays_symbolic(void) {
    printf("  test_output_balance_port_stays_symbolic\n");
    mock_mem_reset();

    test_item_t deposit;
    test_item_t filler;
    item_init(&deposit);
    item_init(&filler);
    item_add_port(&deposit, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_add_reset(&deposit, ACCT_JUNCTION, AMT_100);
    item_add_port(&filler, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_balance_port(&filler, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {deposit.result, filler.result};
    bool survivors[2] = {true, true};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[1].resolved_ports[1].is_symbolic == true);
    assert(mock_mem_outstanding() == 0);
}

// ---- Annotate stage / ACTIVE_WHEN -------------------------------------------

// A MINT_PREDICATE leaves the port active when the port's resolved mint is the one named.
static void test_active_when_mint_predicate_match(void) {
    printf("  test_active_when_mint_predicate_match\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_mint(&item, 0, MINT_X);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);
    assert(survivor == true);
}

// A MINT_PREDICATE excludes the port when the resolved mint differs from the one named.
static void test_active_when_mint_predicate_mismatch(void) {
    printf("  test_active_when_mint_predicate_mismatch\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_mint(&item, 0, MINT_Y);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
}

// A MINT_PREDICATE on a native port with no mint makes the port inactive.
static void test_active_when_mint_predicate_no_mint(void) {
    printf("  test_active_when_mint_predicate_no_mint\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
}

// An excluded junction port is invisible to the scan, so a pair that would collapse over it
// stays two separate instructions.
static void test_active_when_excluded_port_breaks_merge(void) {
    printf("  test_active_when_excluded_port_breaks_merge\n");
    mock_mem_reset();
    test_item_t upstream;
    test_item_t downstream;
    item_init(&upstream);
    item_init(&downstream);
    // Without exclusion this is an exact relay that collapses to one survivor.
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_mint(&upstream, 0, MINT_Y);
    item_add_port(&downstream, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&downstream, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    // The upstream output is active only for MINT_X, but resolved to MINT_Y, so it drops out
    // and no junction remains.
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&upstream, 0, stream, sizeof(stream));

    cs_instruction_result_t items[2] = {upstream.result, downstream.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// A truncated MINT_PREDICATE operand is a malformed stream, which the engine refuses.
static void test_active_when_truncated_mint_predicate(void) {
    printf("  test_active_when_truncated_mint_predicate\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_mint(&item, 0, MINT_X);
    uint8_t stream[10] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == -1);
}

// An opcode outside the vocabulary is a malformed stream, which the engine refuses.
static void test_active_when_unknown_opcode(void) {
    printf("  test_active_when_unknown_opcode\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    uint8_t stream[1] = {0x7F};
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == -1);
}

// IS_SIGNER keeps the port active when its account is the device signer. On an account no
// binding names an owner for, it reports an unknown: such an account is not one known to
// belong to somebody else, and the instruction is pinned to the review rather than emptied.
static void test_active_when_is_signer(void) {
    printf("  test_active_when_is_signer\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};

    test_item_t owned;
    item_init(&owned);
    item_add_port(&owned, CS_PORT_DIRECTION_OUTPUT, SIGNER_DEVICE, AMT_100);
    item_set_port_active_when(&owned, 0, stream, sizeof(stream));
    bool survivor = false;
    assert(cs_merge_engine_run(&owned.result, 1, &ctx.context, &survivor) == 0);
    assert(owned.resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);

    test_item_t foreign;
    item_init(&foreign);
    item_add_port(&foreign, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_set_port_active_when(&foreign, 0, stream, sizeof(stream));
    survivor = false;
    assert(cs_merge_engine_run(&foreign.result, 1, &ctx.context, &survivor) == 0);
    assert(foreign.resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivor == true);
}

// ACCOUNT_USED_ELSEWHERE keeps the port active only when the account appears in another
// instruction, here through its raw account list.
static void test_active_when_account_used_elsewhere(void) {
    printf("  test_active_when_account_used_elsewhere\n");
    mock_mem_reset();
    test_item_t guarded;
    test_item_t other;
    item_init(&guarded);
    item_init(&other);
    item_add_port(&guarded, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_ACCOUNT_USED_ELSEWHERE};
    item_set_port_active_when(&guarded, 0, stream, sizeof(stream));
    item_add_account(&other, ACCT_JUNCTION);

    cs_instruction_result_t used[2] = {guarded.result, other.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(used, 2, NULL, survivors) == 0);
    assert(used[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);

    // With no other instruction referencing it, the same port is excluded.
    item_init(&other);
    cs_instruction_result_t alone[2] = {guarded.result, other.result};
    assert(cs_merge_engine_run(alone, 2, NULL, survivors) == 0);
    assert(alone[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
}

// A MINT_PREDICATE over a token reference no attestation covered decides nothing: the host
// chose not to send the state, so the port is unresolved rather than inactive and its
// instruction keeps its screen.
static void test_active_when_mint_predicate_unread_token(void) {
    printf("  test_active_when_mint_predicate_unread_token\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_unresolved_token(&item, 0);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivor == true);
}

// The same over a DIRECT token that resolved to no mint. What makes the answer a gap is the
// port carrying a token reference the device could not read, not where the reference points.
static void test_active_when_mint_predicate_unread_direct_token(void) {
    printf("  test_active_when_mint_predicate_unread_direct_token\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_unresolved_direct_token(&item, 0);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivor == true);
}

// A NATIVE port names the wrapped-SOL mint outright, so it carries no reference and holding
// no mint of its own is an answer: it is not the mint the predicate names.
static void test_active_when_mint_predicate_native_port_decides(void) {
    printf("  test_active_when_mint_predicate_native_port_decides\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
}

// An unset optional account settles its port inactive, not unresolved, and the
// instruction's other ports stand.
static void test_port_with_unset_account_is_inactive(void) {
    printf("  test_port_with_unset_account_is_inactive\n");
    mock_mem_reset();
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_account_unset(&item, 1);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};
    item_set_port_active_when(&item, 1, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, NULL, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);
    assert(item.resolved_ports[1].activation == CS_PORT_ACTIVATION_INACTIVE);
    assert(survivor == true);
}

// Three-valued AND: a predicate that did not hold settles the port even when an earlier one
// went unread, because under AND nothing unread could have brought it back.
static void test_active_when_evaluated_false_outranks_unread(void) {
    printf("  test_active_when_evaluated_false_outranks_unread\n");
    mock_mem_reset();
    // Stream: MINT_PREDICATE(MINT_X) over an unread token, then ACCOUNT_USED_ELSEWHERE on an
    // account no other instruction mentions. The unread one comes first, so the result is the
    // composition rather than the loop stopping early.
    uint8_t stream[34] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    stream[33] = CS_ACTIVE_WHEN_ACCOUNT_USED_ELSEWHERE;

    test_item_t item;
    test_item_t other;
    item_init(&item);
    item_init(&other);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_unresolved_token(&item, 0);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    cs_instruction_result_t items[2] = {item.result, other.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
}

// Three-valued AND: a predicate that held leaves an unread one deciding the port, so the
// port is unresolved rather than active.
static void test_active_when_held_and_unread_is_unread(void) {
    printf("  test_active_when_held_and_unread_is_unread\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    // Stream: IS_SIGNER, which holds on the device signer, then MINT_PREDICATE over an unread
    // token.
    uint8_t stream[34] = {CS_ACTIVE_WHEN_IS_SIGNER, CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[2], MINT_X, 32);

    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, SIGNER_DEVICE, AMT_100);
    item_set_port_unresolved_token(&item, 0);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, &ctx.context, &survivor) == 0);
    assert(item.resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivor == true);
}

// CREATED_IN_TRANSACTION reads only instructions before its own: an account created later
// does not exist where this instruction executes.
static void test_active_when_created_looks_backwards(void) {
    printf("  test_active_when_created_looks_backwards\n");
    mock_mem_reset();
    uint8_t stream[1] = {CS_ACTIVE_WHEN_CREATED_IN_TRANSACTION};

    test_item_t guarded;
    test_item_t creator;
    item_init(&guarded);
    item_init(&creator);
    item_add_port(&guarded, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_active_when(&guarded, 0, stream, sizeof(stream));
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);

    // The creation comes after the port that asks, so the predicate does not hold.
    cs_instruction_result_t after[2] = {guarded.result, creator.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(after, 2, NULL, survivors) == 0);
    assert(after[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);

    // The same two instructions the other way round: the creation precedes the port and the
    // predicate holds.
    item_init(&guarded);
    item_init(&creator);
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&guarded, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_active_when(&guarded, 0, stream, sizeof(stream));
    cs_instruction_result_t before[2] = {creator.result, guarded.result};
    assert(cs_merge_engine_run(before, 2, NULL, survivors) == 0);
    assert(before[1].resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);
}

// A zero-amount port whose token reference went unread is not a creation marker that is
// absent: CREATED_IN_TRANSACTION reports the unknown rather than answering no.
static void test_active_when_created_unread_marker(void) {
    printf("  test_active_when_created_unread_marker\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t guarded;
    item_init(&creator);
    item_init(&guarded);
    // Zero amount, but the port means to name a token and no attestation resolved it.
    item_add_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_0);
    item_set_port_unresolved_token(&creator, 0);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_CREATED_IN_TRANSACTION};
    item_add_port(&guarded, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_active_when(&guarded, 0, stream, sizeof(stream));

    cs_instruction_result_t items[2] = {creator.result, guarded.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[1].resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivors[1] == true);
}

// The same over a DIRECT token that resolved to no mint, which is a reference the device
// could not read exactly as a RESOLVE one is.
static void test_active_when_created_unread_direct_marker(void) {
    printf("  test_active_when_created_unread_direct_marker\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t guarded;
    item_init(&creator);
    item_init(&guarded);
    item_add_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_0);
    item_set_port_unresolved_direct_token(&creator, 0);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_CREATED_IN_TRANSACTION};
    item_add_port(&guarded, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_active_when(&guarded, 0, stream, sizeof(stream));

    cs_instruction_result_t items[2] = {creator.result, guarded.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[1].resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivors[1] == true);
}

// CREATED_IN_TRANSACTION inherits the unknowns of the ports it reads: a preceding instruction
// that lost a port on the account might have been the one creating it.
static void test_active_when_created_inherits_unread_port(void) {
    printf("  test_active_when_created_inherits_unread_port\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t earlier;
    test_item_t guarded;
    item_init(&earlier);
    item_init(&guarded);
    // The earlier instruction's port on the junction goes unread: no binding says who owns
    // that account.
    uint8_t signer_stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};
    item_add_port(&earlier, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_active_when(&earlier, 0, signer_stream, sizeof(signer_stream));
    uint8_t created_stream[1] = {CS_ACTIVE_WHEN_CREATED_IN_TRANSACTION};
    item_add_port(&guarded, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_set_port_active_when(&guarded, 0, created_stream, sizeof(created_stream));

    cs_instruction_result_t items[2] = {earlier.result, guarded.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(items[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(items[1].resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
}

// An instruction that lost a declared port takes no part in a merge. Excluding one port in
// each direction leaves the rest facing counterparts the descriptor never paired: here the
// surviving 50 leg would be folded onto an endpoint the descriptor placed opposite the 100.
static void test_merge_refused_after_a_port_is_excluded(void) {
    printf("  test_merge_refused_after_a_port_is_excluded\n");
    mock_mem_reset();
    test_item_t upstream;
    test_item_t downstream;
    item_init(&upstream);
    item_init(&downstream);
    // 100 in from the user's account and 50 in from another, 100 out to the junction and 50
    // out elsewhere. The descriptor pairs them by position: 100 in against 100 out.
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_50);
    // The first input and the second output are excluded, which shifts the two directions by
    // different amounts.
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&upstream, 0, stream, sizeof(stream));
    item_set_port_active_when(&upstream, 3, stream, sizeof(stream));
    item_add_port(&downstream, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&downstream, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {upstream.result, downstream.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
    assert(items[0].resolved_ports[3].activation == CS_PORT_ACTIVATION_INACTIVE);
    // Both keep their screen, and the downstream leg still names the junction it reads rather
    // than the account the shifted pairing would have stamped on it.
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_JUNCTION);
    assert(items[1].resolved_ports[0].amount_le == AMT_100);
}

// ---- Hide stage -------------------------------------------------------------

// createdInTransaction hides a survivor when another instruction creates the target account.
static void test_hide_created_in_transaction_hides(void) {
    printf("  test_hide_created_in_transaction_hides\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t hidden;
    item_init(&creator);
    item_init(&hidden);
    // A zero-amount, no-token output is the shape of an account brought into existence.
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&hidden, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {creator.result, hidden.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
}

// A rule whose condition fails leaves the instruction visible.
static void test_hide_rule_fails_stays_visible(void) {
    printf("  test_hide_rule_fails_stays_visible\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t candidate;
    item_init(&creator);
    item_init(&candidate);
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    // Nothing creates ACCT_FAR, so the rule fails.
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_FAR);

    cs_instruction_result_t items[2] = {creator.result, candidate.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1] == true);
}

// Rule sets are ORed: a survivor is hidden when any set passes even though an earlier one
// fails.
static void test_hide_or_across_rule_sets(void) {
    printf("  test_hide_or_across_rule_sets\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t hidden;
    item_init(&creator);
    item_init(&hidden);
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    // Set 0 fails (ACCT_FAR is never created); set 1 passes (ACCT_JUNCTION is created).
    item_add_hide_rule(&hidden, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_FAR);
    item_add_hide_rule(&hidden, 1, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {creator.result, hidden.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1] == false);
}

// Rules within a set are ANDed: one failing rule leaves the whole set, and the instruction,
// unhidden.
static void test_hide_and_within_rule_set(void) {
    printf("  test_hide_and_within_rule_set\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t candidate;
    item_init(&creator);
    item_init(&candidate);
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    // Same set: one rule passes, the other fails, so the set fails.
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_JUNCTION);
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_FAR);

    cs_instruction_result_t items[2] = {creator.result, candidate.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1] == true);
}

// A hide rule whose target failed to resolve evaluates false, leaving the instruction visible.
static void test_hide_unresolved_target_stays_visible(void) {
    printf("  test_hide_unresolved_target_stays_visible\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t candidate;
    item_init(&creator);
    item_init(&candidate);
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, NULL);

    cs_instruction_result_t items[2] = {creator.result, candidate.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1] == true);
}

// accountEffectsDisplayedElsewhere needs another survivor to stand in: a lone instruction
// naming it has nothing to be covered by, so it stays visible.
static void test_hide_account_effects_no_survivor_stays_visible(void) {
    printf("  test_hide_account_effects_no_survivor_stays_visible\n");
    mock_mem_reset();
    test_item_t candidate;
    item_init(&candidate);
    item_add_port(&candidate, CS_PORT_DIRECTION_OUTPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&candidate,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_SOURCE);

    bool survivor = false;
    assert(cs_merge_engine_run(&candidate.result, 1, NULL, &survivor) == 0);
    assert(survivor == true);
}

// Run a hidden instruction moving 50 on the target against a survivor moving the same 50 on it,
// in the given directions and order, and return whether the hidden one is hidden.
static bool directed_cover_hides(uint8_t hidden_direction,
                                 uint8_t survivor_direction,
                                 bool survivor_first) {
    printf("    directed_cover_hides: hidden %d survivor %d survivor_first %d\n",
           hidden_direction,
           survivor_direction,
           survivor_first);
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, hidden_direction, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    if (survivor_direction == CS_PORT_DIRECTION_INPUT) {
        item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);
    } else {
        item_add_port(&survivor, survivor_direction, ACCT_JUNCTION, AMT_50);
    }

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    size_t hidden_index = 0;
    if (survivor_first) {
        memcpy(&items[0], &survivor.result, sizeof(cs_instruction_result_t));
        memcpy(&items[1], &hidden.result, sizeof(cs_instruction_result_t));
        hidden_index = 1;
    }
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1 - hidden_index] == true);
    return !survivors[hidden_index];
}

// A hidden leg moving value is covered only by a hand-off: its credit to the target, spent by a
// later survivor.
static void test_hide_account_effects_value_flow_needs_a_hand_off(void) {
    printf("  test_hide_account_effects_value_flow_needs_a_hand_off\n");
    assert(directed_cover_hides(CS_PORT_DIRECTION_OUTPUT, CS_PORT_DIRECTION_INPUT, false) == true);
    assert(directed_cover_hides(CS_PORT_DIRECTION_INPUT, CS_PORT_DIRECTION_OUTPUT, false) == false);
    assert(directed_cover_hides(CS_PORT_DIRECTION_INPUT, CS_PORT_DIRECTION_INPUT, false) == false);
    assert(directed_cover_hides(CS_PORT_DIRECTION_OUTPUT, CS_PORT_DIRECTION_OUTPUT, false) ==
           false);
    assert(directed_cover_hides(CS_PORT_DIRECTION_OUTPUT, CS_PORT_DIRECTION_INPUT, true) == false);
}

// A survivor that folded in an instruction running before the hidden credit spent a balance the
// credit never reached, so it is no hand-off even though it sits after the hidden instruction.
static void test_hide_account_effects_hand_off_needs_every_merged_instruction_later(void) {
    printf("  test_hide_account_effects_hand_off_needs_every_merged_instruction_later\n");
    mock_mem_reset();
    test_item_t upstream;
    test_item_t hidden;
    test_item_t survivor;
    item_init(&upstream);
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    // The second credit keeps the hidden instruction from collapsing with the survivor.
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_SOURCE);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {upstream.result, hidden.result, survivor.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(items[2].resolved_ports[0].account == ACCT_SOURCE);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// A hidden drain of the target stays visible even when its credit of the same figure is covered.
static void test_hide_account_effects_drain_beside_covered_credit_stays_visible(void) {
    printf("  test_hide_account_effects_drain_beside_covered_credit_stays_visible\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// Run a hidden creation marker on the target against a survivor moving zero on it, in the given
// direction and order, and return whether the marker is hidden.
static bool zero_leg_cover_hides(uint8_t survivor_direction, bool survivor_first) {
    printf("    zero_leg_cover_hides: survivor %d survivor_first %d\n",
           survivor_direction,
           survivor_first);
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_creation_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    if (survivor_direction == CS_PORT_DIRECTION_INPUT) {
        item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_0);
    } else {
        item_add_port(&survivor, survivor_direction, ACCT_JUNCTION, AMT_0);
    }

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    size_t hidden_index = 0;
    if (survivor_first) {
        memcpy(&items[0], &survivor.result, sizeof(cs_instruction_result_t));
        memcpy(&items[1], &hidden.result, sizeof(cs_instruction_result_t));
        hidden_index = 1;
    }
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1 - hidden_index] == true);
    return !survivors[hidden_index];
}

// A zero leg moves nothing, so a zero leg on the target in either direction and order covers it.
static void test_hide_account_effects_zero_leg_has_no_direction(void) {
    printf("  test_hide_account_effects_zero_leg_has_no_direction\n");
    assert(zero_leg_cover_hides(CS_PORT_DIRECTION_INPUT, false) == true);
    assert(zero_leg_cover_hides(CS_PORT_DIRECTION_OUTPUT, false) == true);
    assert(zero_leg_cover_hides(CS_PORT_DIRECTION_INPUT, true) == true);
    assert(zero_leg_cover_hides(CS_PORT_DIRECTION_OUTPUT, true) == true);
}

// A survivor showing a different amount on the target does not re-display the hidden effect, so
// the instruction stays visible.
static void test_hide_account_effects_amount_mismatch_stays_visible(void) {
    printf("  test_hide_account_effects_amount_mismatch_stays_visible\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_100);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// A hidden leg whose token went unread may carry any token, so a survivor moving the same
// figure on the same account under a stated mint does not re-display it.
static void test_hide_account_effects_unread_token_stays_visible(void) {
    printf("  test_hide_account_effects_unread_token_stays_visible\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&hidden, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_unresolved_token(&hidden, 0);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&survivor, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&survivor, 0, MINT_X);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// A whole-balance hidden leg carries no number, so nothing can be said to re-display it: the
// instruction stays visible even though a survivor moves value on the same account.
static void test_hide_account_effects_symbolic_hidden_stays_visible(void) {
    printf("  test_hide_account_effects_symbolic_hidden_stays_visible\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_balance_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// A survivor that only drains a whole balance shows no concrete amount, so it cannot cover a
// hidden concrete amount: the instruction stays visible.
static void test_hide_account_effects_symbolic_survivor_stays_visible(void) {
    printf("  test_hide_account_effects_symbolic_survivor_stays_visible\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_balance_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// A mint the hidden instruction binds the target to must be shown by a survivor's token: the
// matching case hides, the mismatching one stays visible.
static void test_hide_account_effects_mint_binding(void) {
    printf("  test_hide_account_effects_mint_binding\n");
    mock_mem_reset();

    // The survivor's port carries the very mint the hidden instruction bound the target to.
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&hidden, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&hidden, 0, MINT_X);
    item_set_mint_assoc(&hidden, ACCT_JUNCTION, MINT_X);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&survivor, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&survivor, 0, MINT_X);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);

    // The survivor re-displays the hidden leg but not the mint the target is bound to.
    mock_mem_reset();
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&hidden, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&hidden, 0, MINT_Y);
    item_set_mint_assoc(&hidden, ACCT_JUNCTION, MINT_X);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&survivor, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&survivor, 0, MINT_Y);

    cs_instruction_result_t mismatch[2] = {hidden.result, survivor.result};
    bool mismatch_survivors[2] = {false, false};
    assert(cs_merge_engine_run(mismatch, 2, NULL, mismatch_survivors) == 0);
    assert(mismatch_survivors[0] == true);
    assert(mismatch_survivors[1] == true);
}

// A candidate with an OWNER_ASSOC on the target is hidden only when a survivor shows the target.
static void test_hide_account_effects_owner_binding(void) {
    printf("  test_hide_account_effects_owner_binding\n");
    mock_mem_reset();

    // The survivor covers the value-flow port and visibly renders the target account.
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_owner_assoc(&hidden, ACCT_JUNCTION, SIGNER_OTHER);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);
    item_add_account_field(&survivor, 0, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);

    // The survivor covers the port but never renders the target, so the owner binding is not
    // re-displayed.
    mock_mem_reset();
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_set_owner_assoc(&hidden, ACCT_JUNCTION, SIGNER_OTHER);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&survivor, ACCT_JUNCTION, AMT_50);

    cs_instruction_result_t hidden_owner[2] = {hidden.result, survivor.result};
    bool hidden_owner_survivors[2] = {false, false};
    assert(cs_merge_engine_run(hidden_owner, 2, NULL, hidden_owner_survivors) == 0);
    assert(hidden_owner_survivors[0] == true);
    assert(hidden_owner_survivors[1] == true);
}

// A survivor's account field shows the account its slot port names after the merge, not the
// account the field resolved to, and only the shown account covers an owner binding.
static void test_hide_account_effects_owner_binding_after_merge(void) {
    printf("  test_hide_account_effects_owner_binding_after_merge\n");
    mock_mem_reset();

    // The merge repoints the survivor's junction leg to ACCT_SOURCE, so ACCT_JUNCTION leaves the
    // screen and its owner binding stays unshown.
    test_item_t upstream;
    test_item_t survivor;
    test_item_t hidden;
    item_init(&upstream);
    item_init(&survivor);
    item_init(&hidden);
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_add_account_field(&survivor, 0, ACCT_JUNCTION);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_set_owner_assoc(&hidden, ACCT_JUNCTION, SIGNER_OTHER);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);

    cs_instruction_result_t items[3] = {upstream.result, survivor.result, hidden.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(survivors[2] == true);

    // The same field shows ACCT_SOURCE after the merge, which covers an owner binding on it.
    mock_mem_reset();
    item_init(&upstream);
    item_init(&survivor);
    item_init(&hidden);
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_add_account_field(&survivor, 0, ACCT_JUNCTION);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_set_owner_assoc(&hidden, ACCT_SOURCE, SIGNER_OTHER);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_SOURCE);

    cs_instruction_result_t shown[3] = {upstream.result, survivor.result, hidden.result};
    bool shown_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(shown, 3, NULL, shown_survivors) == 0);
    assert(shown_survivors[0] == false);
    assert(shown_survivors[1] == true);
    assert(shown_survivors[2] == false);
    assert(mock_mem_outstanding() == 0);
}

// An unset account field is not on screen, even when a port covers its slot, so it covers no
// owner binding.
static void test_hide_account_effects_owner_binding_unset_field(void) {
    printf("  test_hide_account_effects_owner_binding_unset_field\n");
    mock_mem_reset();

    test_item_t upstream;
    test_item_t survivor;
    test_item_t hidden;
    item_init(&upstream);
    item_init(&survivor);
    item_init(&hidden);
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_add_account_field(&survivor, 0, ACCT_JUNCTION);
    survivor.resolved[0].value_count = 0;
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_set_owner_assoc(&hidden, ACCT_SOURCE, SIGNER_OTHER);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_SOURCE);

    cs_instruction_result_t items[3] = {upstream.result, survivor.result, hidden.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
    assert(items[1].resolved_ports[0].account == ACCT_SOURCE);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// An account field holding several values names no single slot, so it shows no account even
// when a port covers its slot.
static void test_account_field_several_values_shows_no_account(void) {
    printf("  test_account_field_several_values_shows_no_account\n");
    mock_mem_reset();

    test_item_t survivor;
    item_init(&survivor);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_account_field(&survivor, 0, ACCT_JUNCTION);
    assert(cs_account_field_displayed_account(&survivor.result, 0) == ACCT_JUNCTION);

    survivor.resolved[0].value_count = 2;
    assert(cs_account_field_displayed_account(&survivor.result, 0) == NULL);
    assert(mock_mem_outstanding() == 0);
}

// A scoped reset is consumed when a survivor lists the target raw and folded in an instruction
// the reset's scope authorises. A consumer of the wrong program leaves the reset uncovered.
static void test_hide_account_effects_scoped_reset(void) {
    printf("  test_hide_account_effects_scoped_reset\n");
    static uint8_t DISC_CONSUMER[1] = {0x33};
    cs_reset_consumer_t consumers[1] = {{.discriminator = DISC_CONSUMER, .discriminator_size = 1}};

    // The ledger snapshot resets the target, scoped to one consumer program. A symmetric relay
    // producer merges into the survivor, so the survivor folds in the producer's identity while
    // listing the target in its raw account list.
    mock_mem_reset();
    test_item_t ledger;
    test_item_t producer;
    test_item_t survivor;
    item_init(&ledger);
    item_init(&producer);
    item_init(&survivor);
    item_add_reset(&ledger, ACCT_JUNCTION, NULL);
    item_set_last_reset_scope(&ledger, PROGRAM_TOKEN, consumers, 1);
    item_add_hide_rule(&ledger,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    // producer is the scoped consumer: its identity satisfies the reset scope, and its symmetric
    // relay is the leg the merge folds into the survivor.
    item_set_identity(&producer, PROGRAM_TOKEN, DISC_CONSUMER, sizeof(DISC_CONSUMER));
    item_add_port(&producer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&producer, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_FAR, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_add_account(&survivor, ACCT_JUNCTION);

    cs_instruction_result_t items[3] = {ledger.result, producer.result, survivor.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    // producer folded into the survivor; ledger hidden because the survivor consumes its reset.
    assert(survivors[0] == false);
    assert(survivors[1] == false);
    assert(survivors[2] == true);

    // The folded leg belongs to a program the reset scope does not name, so the reset is not
    // consumed and the ledger stays visible.
    mock_mem_reset();
    item_init(&ledger);
    item_init(&producer);
    item_init(&survivor);
    item_add_reset(&ledger, ACCT_JUNCTION, NULL);
    item_set_last_reset_scope(&ledger, PROGRAM_TOKEN, consumers, 1);
    item_add_hide_rule(&ledger,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_set_identity(&producer, PROGRAM_OTHER, DISC_CONSUMER, sizeof(DISC_CONSUMER));
    item_add_port(&producer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&producer, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_FAR, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_add_account(&survivor, ACCT_JUNCTION);

    cs_instruction_result_t out_of_scope[3] = {ledger.result, producer.result, survivor.result};
    bool out_of_scope_survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(out_of_scope, 3, NULL, out_of_scope_survivors) == 0);
    assert(out_of_scope_survivors[0] == true);
    assert(out_of_scope_survivors[1] == false);
    assert(out_of_scope_survivors[2] == true);
}

// Run a hidden instruction resetting the target in the SPL domain of reset_mint against a survivor
// moving value on the target in the given domain, and return whether the hidden one stays visible.
static bool reset_hidden_stays_visible(const uint8_t *reset_mint,
                                       uint8_t survivor_value_kind,
                                       const uint8_t *survivor_mint) {
    printf("    reset_hidden_stays_visible: survivor value kind %d\n", survivor_value_kind);
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_reset(&hidden, ACCT_JUNCTION, NULL);
    item_set_last_reset_token_domain(&hidden, reset_mint);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);
    item_add_account(&survivor, ACCT_JUNCTION);
    item_set_port_value_kind(&survivor, 0, survivor_value_kind);
    if (survivor_mint != NULL) {
        item_set_port_mint(&survivor, 0, survivor_mint);
    }

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1] == true);
    return survivors[0];
}

// A reset is consumed only by a survivor port in the reset's own domain, and a reset with no
// resolved domain is consumed by no port.
static void test_hide_account_effects_reset_domain(void) {
    printf("  test_hide_account_effects_reset_domain\n");
    assert(reset_hidden_stays_visible(MINT_X, CS_VALUE_KIND_SPL_TOKEN, MINT_X) == false);
    assert(reset_hidden_stays_visible(MINT_X, CS_VALUE_KIND_NATIVE, NULL) == true);
    assert(reset_hidden_stays_visible(MINT_X, CS_VALUE_KIND_SPL_TOKEN, MINT_Y) == true);
    assert(reset_hidden_stays_visible(NULL, CS_VALUE_KIND_SPL_TOKEN, MINT_X) == true);
}

// Run a hidden instruction resetting the target in the SPL domain of reset_mint, scoped to the
// token program, against a survivor of the given program moving MINT_X value on the target, and
// return whether the hidden one stays visible.
static bool scoped_reset_hidden_stays_visible(const uint8_t *survivor_program,
                                              const uint8_t *reset_mint,
                                              bool survivor_lists_target) {
    printf("    scoped_reset_hidden_stays_visible: survivor program 0x%02x lists target %d\n",
           survivor_program[0],
           survivor_lists_target);
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_reset(&hidden, ACCT_JUNCTION, NULL);
    item_set_last_reset_token_domain(&hidden, reset_mint);
    item_set_last_reset_scope(&hidden, PROGRAM_TOKEN, NULL, 0);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_set_identity(&survivor, survivor_program, NULL, 0);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);
    item_set_port_value_kind(&survivor, 0, CS_VALUE_KIND_SPL_TOKEN);
    item_set_port_mint(&survivor, 0, MINT_X);
    if (survivor_lists_target) {
        item_add_account(&survivor, ACCT_JUNCTION);
    }

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[1] == true);
    return survivors[0];
}

// A survivor port on the target consumes a scoped reset only in the reset's domain and when the
// survivor folded in an instruction the scope authorises. A scoped reset with no resolved domain
// is consumed by nothing.
static void test_hide_account_effects_scoped_reset_port(void) {
    printf("  test_hide_account_effects_scoped_reset_port\n");
    assert(scoped_reset_hidden_stays_visible(PROGRAM_TOKEN, MINT_X, false) == false);
    assert(scoped_reset_hidden_stays_visible(PROGRAM_OTHER, MINT_X, true) == true);
    assert(scoped_reset_hidden_stays_visible(PROGRAM_TOKEN, MINT_Y, false) == true);
    assert(scoped_reset_hidden_stays_visible(PROGRAM_TOKEN, NULL, true) == true);
}

// Run a hidden ledger snapshot with a witnessed scope against a survivor that folds in the scoped
// consumer, the consumer reading `consumer_ledger`, and return whether the snapshot stays visible.
static bool witnessed_reset_hidden_stays_visible(const uint8_t *consumer_ledger) {
    printf("    witnessed_reset_hidden_stays_visible: consumer ledger 0x%02x\n",
           consumer_ledger[0]);
    static uint8_t DISC_CONSUMER[1] = {0x33};
    cs_reset_consumer_t consumers[1] = {
        {.discriminator = DISC_CONSUMER, .discriminator_size = 1, .consumer_account_index = 0}};

    mock_mem_reset();
    test_item_t ledger;
    test_item_t producer;
    test_item_t survivor;
    item_init(&ledger);
    item_init(&producer);
    item_init(&survivor);
    item_add_reset(&ledger, ACCT_JUNCTION, NULL);
    item_set_last_reset_witness(&ledger, PROGRAM_TOKEN, LEDGER_DECLARED, consumers, 1);
    item_add_hide_rule(&ledger,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_set_identity(&producer, PROGRAM_TOKEN, DISC_CONSUMER, sizeof(DISC_CONSUMER));
    item_add_account(&producer, consumer_ledger);
    item_add_port(&producer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&producer, CS_PORT_DIRECTION_OUTPUT, ACCT_FAR, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_FAR, AMT_100);
    item_add_port(&survivor, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    // The unknown slot before the target must be skipped, not read.
    item_add_account(&survivor, NULL);
    item_add_account(&survivor, ACCT_JUNCTION);

    cs_instruction_result_t items[3] = {ledger.result, producer.result, survivor.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
    return survivors[0];
}

// A witnessed snapshot is consumed only by a folded consumer that reads the ledger it wrote.
static void test_hide_account_effects_witnessed_reset(void) {
    printf("  test_hide_account_effects_witnessed_reset\n");
    assert(witnessed_reset_hidden_stays_visible(LEDGER_DECLARED) == false);
    assert(witnessed_reset_hidden_stays_visible(LEDGER_OTHER) == true);
}

// A survivor that renders the target but never re-displays a hidden value-flow effect leaves the
// instruction visible: representation alone is not coverage.
static void test_hide_account_effects_represented_not_covered(void) {
    printf("  test_hide_account_effects_represented_not_covered\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    item_add_port(&hidden, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    // Renders the target but moves no value on it.
    item_add_account_field(&survivor, 0, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
}

// A hidden instruction with no effect of its own on the target is hidden as soon as a survivor
// stands in for the account, since erasing it loses nothing.
static void test_hide_account_effects_no_effect_represented_hides(void) {
    printf("  test_hide_account_effects_no_effect_represented_hides\n");
    mock_mem_reset();
    test_item_t hidden;
    test_item_t survivor;
    item_init(&hidden);
    item_init(&survivor);
    // Names the condition on ACCT_JUNCTION but declares no port, reset or binding on it.
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&hidden,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_port(&survivor, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_50);

    cs_instruction_result_t items[2] = {hidden.result, survivor.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
}

// A candidate coverer the forward pass already hid no longer stands in for the account, so an
// instruction relying on it stays visible.
static void test_hide_account_effects_coverer_hidden_earlier(void) {
    printf("  test_hide_account_effects_coverer_hidden_earlier\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    // The only account carrying the target is itself hidden by an isSigner rule that fires
    // first, since it sits at the lower index. Only a zero leg can be covered by an earlier
    // instruction.
    test_item_t coverer;
    test_item_t candidate;
    item_init(&coverer);
    item_init(&candidate);
    item_add_port(&coverer, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_0);
    item_add_hide_rule(&coverer, 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);
    item_add_creation_port(&candidate, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_hide_rule(&candidate,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {coverer.result, candidate.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == true);
}

// A hide resting on a witness the forward pass then hides is retracted, so the effect reaches
// a screen. The mirror of the test above: here the witness sits at the higher index, so the
// forward pass reads it as visible and only the backward pass can settle the question.
static void test_hide_retracted_when_its_witness_is_hidden_later(void) {
    printf("  test_hide_retracted_when_its_witness_is_hidden_later\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    test_item_t candidate;
    test_item_t witness;
    item_init(&candidate);
    item_init(&witness);
    item_add_port(&candidate, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&candidate,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    // The witness spends the credit of the candidate, and its isSigner rule hides it.
    item_add_unmergeable_spend(&witness, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&witness, 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);

    cs_instruction_result_t items[2] = {candidate.result, witness.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
}

// A hide keeps standing while one witness still shows: the backward pass re-runs the predicate
// rather than following the witness that justified the hide first.
static void test_hide_survives_on_any_witness_still_standing(void) {
    printf("  test_hide_survives_on_any_witness_still_standing\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t first;
    test_item_t second;
    test_item_t witness;
    item_init(&first);
    item_init(&second);
    item_init(&witness);
    item_add_port(&first, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&first,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_unmergeable_spend(&second, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&second, 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);
    // Spends the same credit and has no rule of its own, so it stays on screen.
    item_add_unmergeable_spend(&witness, ACCT_JUNCTION, AMT_50);

    cs_instruction_result_t items[3] = {first.result, second.result, witness.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, &ctx.context, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
}

// A hide retracted by the backward pass becomes a witness for the hide below it, which is
// what the reverse order buys: every potential witness settles before the hides leaning on it.
static void test_retracted_hide_covers_the_instruction_below_it(void) {
    printf("  test_retracted_hide_covers_the_instruction_below_it\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    // A chain of four instructions: each one credits its own account and spends the credit of
    // the one before it. The first three owe their hide to the next one's spend, the last owes
    // nothing, so the backward pass meets one hide it cannot retract.
    const uint8_t *chain_accounts[4] = {ACCT_SOURCE, ACCT_JUNCTION, ACCT_DEST, ACCT_FAR};
    test_item_t items_under_test[4];
    for (size_t i = 0; i < 4; i++) {
        item_init(&items_under_test[i]);
        item_add_port(&items_under_test[i], CS_PORT_DIRECTION_OUTPUT, chain_accounts[i], AMT_50);
        if (i > 0) {
            item_add_unmergeable_spend(&items_under_test[i], chain_accounts[i - 1], AMT_50);
        }
    }
    for (size_t i = 0; i < 3; i++) {
        item_add_hide_rule(&items_under_test[i],
                           0,
                           CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                           chain_accounts[i]);
    }
    item_add_hide_rule(&items_under_test[3], 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);

    cs_instruction_result_t items[4] = {items_under_test[0].result,
                                        items_under_test[1].result,
                                        items_under_test[2].result,
                                        items_under_test[3].result};
    bool survivors[4] = {false, false, false, false};
    assert(cs_merge_engine_run(items, 4, &ctx.context, survivors) == 0);
    // Instruction 3 keeps its own hide, so instruction 2 loses its witness and comes back.
    // Instruction 1 then re-checks against a visible instruction 2 and keeps its hide, which
    // leaves instruction 0 without its witness.
    assert(survivors[0] == true);
    assert(survivors[1] == false);
    assert(survivors[2] == true);
    assert(survivors[3] == false);
}

// A hide whose coverage rule set loses its witness stays hidden when a second rule set still
// passes: the backward pass re-runs the rule sets rather than reading back the witness the
// forward pass settled on.
static void test_hide_second_rule_set_survives_the_retract_pass(void) {
    printf("  test_hide_second_rule_set_survives_the_retract_pass\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    test_item_t candidate;
    test_item_t witness;
    item_init(&candidate);
    item_init(&witness);
    item_add_port(&candidate, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&candidate,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_JUNCTION);
    item_add_hide_rule(&candidate, 1, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);
    item_add_unmergeable_spend(&witness, ACCT_JUNCTION, AMT_50);
    item_add_hide_rule(&witness, 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);

    cs_instruction_result_t items[2] = {candidate.result, witness.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == false);
    assert(survivors[1] == false);
}

// The isSigner hide condition holds on the device key only, while the ACTIVE_WHEN predicate
// of the same name also accepts a token account bound to it.
static void test_hide_is_signer_ignores_owner_binding(void) {
    printf("  test_hide_is_signer_ignores_owner_binding\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    context_add_owner_binding(&ctx, ACCT_DEST, SIGNER_DEVICE, 0);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};

    test_item_t candidate;
    item_init(&candidate);
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_port(&candidate, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_50);
    item_set_port_active_when(&candidate, 1, stream, sizeof(stream));
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_IS_SIGNER, ACCT_DEST);

    bool survivor = false;
    assert(cs_merge_engine_run(&candidate.result, 1, &ctx.context, &survivor) == 0);
    assert(candidate.resolved_ports[1].activation == CS_PORT_ACTIVATION_ACTIVE);
    assert(survivor == true);
}

// IS_SIGNER on an account whose owner binding is not in effect yet reports an unknown.
static void test_active_when_is_signer_owner_binding_not_yet_in_effect(void) {
    printf("  test_active_when_is_signer_owner_binding_not_yet_in_effect\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    context_add_owner_binding(&ctx, ACCT_DEST, SIGNER_DEVICE, 1);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};

    test_item_t earlier;
    item_init(&earlier);
    item_add_port(&earlier, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_active_when(&earlier, 0, stream, sizeof(stream));
    test_item_t later;
    item_init(&later);
    item_add_port(&later, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_active_when(&later, 0, stream, sizeof(stream));

    cs_instruction_result_t items[2] = {earlier.result, later.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(earlier.resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(later.resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);
}

// isAnotherSigner hides a survivor whose target is a co-signer, but not the device signer.
static void test_hide_is_another_signer(void) {
    printf("  test_hide_is_another_signer\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    context_add_signer(&ctx, SIGNER_DEVICE);
    context_add_signer(&ctx, SIGNER_OTHER);

    test_item_t other_signer;
    item_init(&other_signer);
    item_add_port(&other_signer, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&other_signer, 0, CS_HIDE_CONDITION_IS_ANOTHER_SIGNER, SIGNER_OTHER);
    bool survivor = false;
    assert(cs_merge_engine_run(&other_signer.result, 1, &ctx.context, &survivor) == 0);
    assert(survivor == false);

    // The device signer is a signer, but never "another" one, so the rule leaves it visible.
    test_item_t device;
    item_init(&device);
    item_add_port(&device, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&device, 0, CS_HIDE_CONDITION_IS_ANOTHER_SIGNER, SIGNER_DEVICE);
    assert(cs_merge_engine_run(&device.result, 1, &ctx.context, &survivor) == 0);
    assert(survivor == true);
}

// A co-signing token account bound to the device signer holds its own key, so it is another
// signer for both the hide condition and the ACTIVE_WHEN predicate.
static void test_is_another_signer_counts_bound_cosigner(void) {
    printf("  test_is_another_signer_counts_bound_cosigner\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    context_add_signer(&ctx, SIGNER_DEVICE);
    context_add_signer(&ctx, ACCT_DEST);
    context_add_owner_binding(&ctx, ACCT_DEST, SIGNER_DEVICE, 0);
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_ANOTHER_SIGNER};

    test_item_t candidate;
    item_init(&candidate);
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_port(&candidate, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_50);
    item_set_port_active_when(&candidate, 1, stream, sizeof(stream));
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_IS_ANOTHER_SIGNER, ACCT_DEST);

    bool survivor = false;
    assert(cs_merge_engine_run(&candidate.result, 1, &ctx.context, &survivor) == 0);
    assert(candidate.resolved_ports[1].activation == CS_PORT_ACTIVATION_ACTIVE);
    assert(survivor == false);
}

// Several ACTIVE_WHEN predicates on one port are ANDed: the port is excluded when any one
// fails, even though another holds.
static void test_active_when_multiple_predicates_anded(void) {
    printf("  test_active_when_multiple_predicates_anded\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    // Stream: IS_SIGNER then MINT_PREDICATE(MINT_X).
    uint8_t stream[34] = {CS_ACTIVE_WHEN_IS_SIGNER, CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[2], MINT_X, 32);

    // IS_SIGNER holds (the account is the device signer) but the mint is MINT_Y, so the AND fails.
    test_item_t mismatch;
    item_init(&mismatch);
    item_add_port(&mismatch, CS_PORT_DIRECTION_OUTPUT, SIGNER_DEVICE, AMT_100);
    item_set_port_mint(&mismatch, 0, MINT_Y);
    item_set_port_active_when(&mismatch, 0, stream, sizeof(stream));
    bool survivor = false;
    assert(cs_merge_engine_run(&mismatch.result, 1, &ctx.context, &survivor) == 0);
    assert(mismatch.resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);

    // With both predicates satisfied the port stays active.
    test_item_t both;
    item_init(&both);
    item_add_port(&both, CS_PORT_DIRECTION_OUTPUT, SIGNER_DEVICE, AMT_100);
    item_set_port_mint(&both, 0, MINT_X);
    item_set_port_active_when(&both, 0, stream, sizeof(stream));
    assert(cs_merge_engine_run(&both.result, 1, &ctx.context, &survivor) == 0);
    assert(both.resolved_ports[0].activation == CS_PORT_ACTIVATION_ACTIVE);
}

// Cross-stage: a creation port excluded by ACTIVE_WHEN is invisible to createdInTransaction,
// so a hide rule keyed on that account does not fire.
static void test_hide_created_ignores_excluded_port(void) {
    printf("  test_hide_created_ignores_excluded_port\n");
    mock_mem_reset();
    test_item_t creator;
    test_item_t candidate;
    item_init(&creator);
    item_init(&candidate);
    // A creation output on the junction, but excluded: MINT_PREDICATE cannot hold on a port
    // whose token resolved to no mint.
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&creator, 0, stream, sizeof(stream));
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&candidate, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {creator.result, candidate.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(items[0].resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
    // The creation was excluded, so createdInTransaction is false and the candidate stays visible.
    assert(survivors[1] == true);
}

// An instruction holding an unread port keeps its screen whatever its HIDE_RULEs say: a rule
// reasons about accounts and never about the movement that went unread.
static void test_hide_refused_on_a_pinned_instruction(void) {
    printf("  test_hide_refused_on_a_pinned_instruction\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t pinned;
    test_item_t other;
    item_init(&pinned);
    item_init(&other);
    item_add_port(&pinned, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    // A second port whose IS_SIGNER goes unread: no binding says who owns the account.
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};
    item_add_port(&pinned, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_set_port_active_when(&pinned, 1, stream, sizeof(stream));
    // A rule set that passes: the source account appears in the other instruction.
    item_add_hide_rule(&pinned, 0, CS_HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE, ACCT_SOURCE);
    item_add_account(&other, ACCT_SOURCE);

    cs_instruction_result_t items[2] = {pinned.result, other.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(items[0].resolved_ports[1].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivors[0] == true);
}

// An amount the device could not read is not an amount of zero: the port states a movement
// of unknown size, so it carries no leg and keeps its instruction on the review.
static void test_unread_port_amount_pins_its_instruction(void) {
    printf("  test_unread_port_amount_pins_its_instruction\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t pinned;
    test_item_t other;
    item_init(&pinned);
    item_init(&other);
    item_add_port(&pinned, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    // The port's own ARGUMENT_PATH came back absent, so no figure and no bound reached it.
    item_add_port(&pinned, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, NULL);
    pinned.resolved_ports[1].amount_unread = true;
    // A rule set that would otherwise pass: the source appears in the other instruction.
    item_add_hide_rule(&pinned, 0, CS_HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE, ACCT_SOURCE);
    item_add_account(&other, ACCT_SOURCE);

    cs_instruction_result_t items[2] = {pinned.result, other.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(items[0].resolved_ports[1].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivors[0] == true);
}

// A predicate the engine evaluated false settles the port on its own: the movement does not
// happen, so there is no amount to want and nothing is left unread.
static void test_inactive_port_with_unread_amount_stays_inactive(void) {
    printf("  test_inactive_port_with_unread_amount_stays_inactive\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&item, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, NULL);
    item.resolved_ports[1].amount_unread = true;
    // A native port is not the mint this predicate names, which the engine can decide.
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 1, stream, sizeof(stream));

    cs_instruction_result_t items[1] = {item.result};
    bool survivors[1] = {false};
    assert(cs_merge_engine_run(items, 1, &ctx.context, survivors) == 0);
    assert(items[0].resolved_ports[1].activation == CS_PORT_ACTIVATION_INACTIVE);
}

// A RESET_VALUE the device could not read establishes nothing. Reading it as the implicit
// zero of an omitted value would be the strongest claim the substructure can make, made on
// the one input the device failed to obtain, and the collapse would rest on it.
static void test_unread_reset_value_vouches_for_no_account(void) {
    printf("  test_unread_reset_value_vouches_for_no_account\n");
    mock_mem_reset();
    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    create.resolved_resets[0].value_unread = true;
    create.resets[0].has_reset_value = true;

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    // Without a reset it can stand on, the symbolic junction does not collapse and both
    // legs stay on the review.
    assert(survivors[1] == true);
    assert(survivors[2] == true);
}

// A port the engine evaluated and found inactive pins nothing: the same instruction with the
// same passing rule set is hidden, which is what the pin above is measured against.
static void test_hide_applies_when_the_lost_port_was_decided(void) {
    printf("  test_hide_applies_when_the_lost_port_was_decided\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t hidden;
    test_item_t other;
    item_init(&hidden);
    item_init(&other);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    // The same second port, excluded on a predicate the engine did evaluate: a native port is
    // not the mint the predicate names.
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_50);
    item_set_port_active_when(&hidden, 1, stream, sizeof(stream));
    item_add_hide_rule(&hidden, 0, CS_HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE, ACCT_SOURCE);
    item_add_account(&other, ACCT_SOURCE);

    cs_instruction_result_t items[2] = {hidden.result, other.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(items[0].resolved_ports[1].activation == CS_PORT_ACTIVATION_INACTIVE);
    assert(survivors[0] == false);
}

// A raw slot whose address the device could not resolve is skipped, and the slots after it are
// still read.
static void test_hide_account_used_elsewhere_skips_unknown_slot(void) {
    printf("  test_hide_account_used_elsewhere_skips_unknown_slot\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t hidden;
    test_item_t other;
    item_init(&hidden);
    item_init(&other);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_hide_rule(&hidden, 0, CS_HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE, ACCT_SOURCE);
    item_add_account(&other, NULL);
    item_add_account(&other, ACCT_SOURCE);

    cs_instruction_result_t items[2] = {hidden.result, other.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == false);
    assert(mock_mem_outstanding() == 0);
}

// Hide runs over merge survivors: an instruction that absorbed another is still hidden when
// its rule fires post-merge.
static void test_hide_applies_to_merge_survivor(void) {
    printf("  test_hide_applies_to_merge_survivor\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t upstream;
    test_item_t downstream;
    item_init(&upstream);
    item_init(&downstream);
    // Exact relay: upstream is consumed into downstream, which survives the scan.
    item_add_port(&upstream, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&upstream, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&downstream, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&downstream, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    // The survivor carries a hide rule that fires, so it drops out after the merge.
    item_add_hide_rule(&downstream, 0, CS_HIDE_CONDITION_IS_SIGNER, SIGNER_DEVICE);

    cs_instruction_result_t items[2] = {upstream.result, downstream.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == false);  // consumed by the merge
    assert(survivors[1] == false);  // survived the merge, then hidden
}

// ---- Hidden instructions ----------------------------------------------------

// A hidden instruction is dropped and its neighbours are untouched.
static void test_declared_hidden_instruction_is_dropped(void) {
    printf("  test_declared_hidden_instruction_is_dropped\n");
    mock_mem_reset();

    test_item_t visible;
    test_item_t noop;
    item_init(&visible);
    item_init(&noop);
    item_add_port(&visible, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&visible, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    noop.template.operation_type = NULL;

    cs_instruction_result_t items[2] = {visible.result, noop.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, NULL, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == false);
    assert(mock_mem_outstanding() == 0);
}

// A hidden instruction writing the junction still stops the forward scan.
static void test_declared_hidden_instruction_still_stops_the_scan(void) {
    printf("  test_declared_hidden_instruction_still_stops_the_scan\n");
    mock_mem_reset();

    test_item_t a;
    test_item_t toucher;
    test_item_t b;
    item_init(&a);
    item_init(&toucher);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_writable(&toucher, ACCT_JUNCTION);
    toucher.template.operation_type = NULL;
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[3] = {a.result, toucher.result, b.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == true);   // the merge was refused
    assert(survivors[1] == false);  // hidden, but it still blocked the collapse
    assert(survivors[2] == true);
    assert(mock_mem_outstanding() == 0);
}

// An instruction is removed for having no intent only when it also moves no value: the port
// is the value flow, and value flow is the user's business whatever the intent says.
static void test_intent_less_removal_needs_empty_ports(void) {
    printf("  test_intent_less_removal_needs_empty_ports\n");
    mock_mem_reset();

    test_item_t mover;
    item_init(&mover);
    item_add_port(&mover, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    mover.template.operation_type = NULL;
    bool survivor = false;
    assert(cs_merge_engine_run(&mover.result, 1, NULL, &survivor) == 0);
    assert(survivor == true);

    // The same instruction with its port gone carries nothing for the user to review.
    test_item_t empty;
    item_init(&empty);
    item_add_port(&empty, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    empty.template.operation_type = NULL;
    item_clear_ports(&empty);
    survivor = false;
    assert(cs_merge_engine_run(&empty.result, 1, NULL, &survivor) == 0);
    assert(survivor == false);
}

// An intent-less instruction whose only port went unread is not one that moves nothing. The
// empty port list records what the device could not read, so the instruction keeps a screen.
static void test_intent_less_removal_refused_on_a_pinned_instruction(void) {
    printf("  test_intent_less_removal_refused_on_a_pinned_instruction\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);

    test_item_t pinned;
    item_init(&pinned);
    // IS_SIGNER on an account no binding names an owner for: the predicate tests nothing.
    uint8_t stream[1] = {CS_ACTIVE_WHEN_IS_SIGNER};
    item_add_port(&pinned, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_set_port_active_when(&pinned, 0, stream, sizeof(stream));
    pinned.template.operation_type = NULL;

    bool survivor = false;
    assert(cs_merge_engine_run(&pinned.result, 1, &ctx.context, &survivor) == 0);
    assert(pinned.resolved_ports[0].activation == CS_PORT_ACTIVATION_UNRESOLVED);
    assert(survivor == true);

    // The same instruction with the predicate evaluated and found false is removed: there the
    // empty port list is an answer about this transaction.
    test_item_t decided;
    item_init(&decided);
    uint8_t mint_stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&mint_stream[1], MINT_X, 32);
    item_add_port(&decided, CS_PORT_DIRECTION_OUTPUT, ACCT_OTHER, AMT_100);
    item_set_port_active_when(&decided, 0, mint_stream, sizeof(mint_stream));
    decided.template.operation_type = NULL;
    survivor = false;
    assert(cs_merge_engine_run(&decided.result, 1, &ctx.context, &survivor) == 0);
    assert(decided.resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
    assert(survivor == false);
}

// An intent-less instruction's ACCOUNT_RESET still admits the symbolic junction collapse.
static void test_declared_hidden_instruction_reset_still_admits(void) {
    printf("  test_declared_hidden_instruction_reset_still_admits\n");
    mock_mem_reset();

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);
    // No intent and no port is what removes an instruction. The reset it declares is a
    // statement about chain state and holds whether or not the instruction has a screen.
    create.template.operation_type = NULL;
    item_clear_ports(&create);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, NULL, survivors) == 0);
    assert(survivors[0] == false);  // hidden
    assert(survivors[1] == true);
    assert(survivors[2] == false);  // collapsed into the transfer, on the hidden reset
    assert(items[1].resolved_ports[1].mint == MINT_X);
    assert(items[1].resolved_ports[1].amount_le == AMT_100);
    assert(mock_mem_outstanding() == 0);
}

// A hidden instruction shows nothing, so accountEffectsDisplayedElsewhere finds no cover
// behind it.
static void test_declared_hidden_instruction_covers_nothing(void) {
    printf("  test_declared_hidden_instruction_covers_nothing\n");
    mock_mem_reset();

    test_context_t ctx;
    context_init(&ctx, SIGNER_DEVICE);
    test_item_t candidate;
    test_item_t cover;
    item_init(&candidate);
    item_init(&cover);
    item_add_port(&candidate, CS_PORT_DIRECTION_INPUT, ACCT_OTHER, AMT_100);
    item_add_hide_rule(&candidate,
                       0,
                       CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE,
                       ACCT_SOURCE);
    // The only other instruction naming the account declares no intent and no value flow, so
    // it is removed and has no screen on which to represent anything.
    item_add_account_field(&cover, 0, ACCT_SOURCE);
    cover.template.operation_type = NULL;

    cs_instruction_result_t items[2] = {candidate.result, cover.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == true);   // nothing displays the account, so the rule fails
    assert(survivors[1] == false);  // hidden
    assert(mock_mem_outstanding() == 0);
}

// ============================================================================
// Full instruction display
// ============================================================================

// Build a context that asks for every reviewable instruction on its own screen.
static void context_init_full_instruction_display(test_context_t *ctx,
                                                  const uint8_t *device_signer) {
    context_init(ctx, device_signer);
    ctx->context.full_instruction_display = true;
}

// The chain of test_exact_relay_collapses_and_propagates, which keeps both screens.
static void test_full_display_keeps_an_exact_relay(void) {
    printf("  test_full_display_keeps_an_exact_relay\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init_full_instruction_display(&ctx, SIGNER_DEVICE);

    test_item_t a;
    test_item_t b;
    item_init(&a);
    item_init(&b);
    item_add_port(&a, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_100);
    item_add_port(&a, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_INPUT, ACCT_JUNCTION, AMT_100);
    item_add_port(&b, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);

    cs_instruction_result_t items[2] = {a.result, b.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    // No leg was repointed, so the second instruction still names the account the value
    // reached it through rather than the source the collapse would have propagated.
    assert(items[1].resolved_ports[0].account == ACCT_JUNCTION);
    assert(mock_mem_outstanding() == 0);
}

// The wrap chain of test_symbolic_junction_collapses, which keeps all three screens.
static void test_full_display_keeps_a_symbolic_junction(void) {
    printf("  test_full_display_keeps_a_symbolic_junction\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init_full_instruction_display(&ctx, SIGNER_DEVICE);

    test_item_t create;
    test_item_t transfer;
    test_item_t wrap;
    build_wrap_chain(&create, &transfer, &wrap);

    cs_instruction_result_t items[3] = {create.result, transfer.result, wrap.result};
    bool survivors[3] = {false, false, false};
    assert(cs_merge_engine_run(items, 3, &ctx.context, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(survivors[2] == true);
    // The transfer's output leg names neither the mint the wrap produced nor its token
    // domain: it is the leg the descriptor declared.
    assert(items[1].resolved_ports[1].account == ACCT_JUNCTION);
    assert(items[1].resolved_ports[1].mint == NULL);
    assert(mock_mem_outstanding() == 0);
}

// The pair of test_hide_created_in_transaction_hides, which keeps both screens.
static void test_full_display_keeps_a_hidden_instruction(void) {
    printf("  test_full_display_keeps_a_hidden_instruction\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init_full_instruction_display(&ctx, SIGNER_DEVICE);

    test_item_t creator;
    test_item_t hidden;
    item_init(&creator);
    item_init(&hidden);
    item_add_creation_port(&creator, CS_PORT_DIRECTION_OUTPUT, ACCT_JUNCTION);
    item_add_port(&hidden, CS_PORT_DIRECTION_INPUT, ACCT_SOURCE, AMT_50);
    item_add_hide_rule(&hidden, 0, CS_HIDE_CONDITION_CREATED_IN_TRANSACTION, ACCT_JUNCTION);

    cs_instruction_result_t items[2] = {creator.result, hidden.result};
    bool survivors[2] = {false, false};
    assert(cs_merge_engine_run(items, 2, &ctx.context, survivors) == 0);
    assert(survivors[0] == true);
    assert(survivors[1] == true);
    assert(mock_mem_outstanding() == 0);
}

// An instruction declaring no intent has no screen to reach, whatever the user asked to see.
static void test_full_display_still_drops_an_intent_less_instruction(void) {
    printf("  test_full_display_still_drops_an_intent_less_instruction\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init_full_instruction_display(&ctx, SIGNER_DEVICE);

    test_item_t empty;
    item_init(&empty);
    empty.template.operation_type = NULL;
    item_clear_ports(&empty);

    bool survivor = false;
    assert(cs_merge_engine_run(&empty.result, 1, &ctx.context, &survivor) == 0);
    assert(survivor == false);
    assert(mock_mem_outstanding() == 0);
}

// The Annotate stage still runs, so a port the descriptor excluded draws nothing.
static void test_full_display_still_excludes_an_inactive_port(void) {
    printf("  test_full_display_still_excludes_an_inactive_port\n");
    mock_mem_reset();
    test_context_t ctx;
    context_init_full_instruction_display(&ctx, SIGNER_DEVICE);

    test_item_t item;
    item_init(&item);
    item_add_port(&item, CS_PORT_DIRECTION_OUTPUT, ACCT_DEST, AMT_100);
    item_set_port_mint(&item, 0, MINT_Y);
    // The port is active only for MINT_X, and it resolved to MINT_Y.
    uint8_t stream[33] = {CS_ACTIVE_WHEN_MINT_PREDICATE};
    memcpy(&stream[1], MINT_X, 32);
    item_set_port_active_when(&item, 0, stream, sizeof(stream));

    bool survivor = false;
    assert(cs_merge_engine_run(&item.result, 1, &ctx.context, &survivor) == 0);
    assert(survivor == true);
    assert(item.result.resolved_ports[0].activation == CS_PORT_ACTIVATION_INACTIVE);
    assert(cs_port_is_active(&item.result.resolved_ports[0]) == false);
    assert(mock_mem_outstanding() == 0);
}

int main(void) {
    printf("cs_merge_engine_test\n");
    test_no_ports_all_survive();
    test_zero_instructions();
    test_null_with_nonzero_count();
    test_null_survivors_with_nonzero_count();
    test_single_instruction();
    test_scratch_allocation_failure();
    test_partial_allocation_failure();

    test_exact_relay_collapses_and_propagates();
    test_exact_relay_keeps_the_survivor_leaf();
    test_exact_relay_amount_mismatch();
    test_account_mismatch();
    test_token_mismatch();
    test_value_kind_change_collapses();
    test_lamports_do_not_fuse_with_a_token();
    test_unresolved_mint_does_not_fuse_with_lamports();
    test_two_unresolved_mints_do_not_fuse();
    test_creation_marker_agrees_with_a_stated_mint();
    test_asymmetric_consumed_refused();
    test_three_link_chain();
    test_no_output_ports();
    test_legs_disagree_on_rule();

    test_non_adjacent_chain_collapses();
    test_writable_overlap_stops_the_scan();
    test_incomplete_writable_list_stops_the_scan();

    test_transformer_survives_over_rule_default();
    test_unread_far_leg_token_makes_a_transformer();
    test_unread_far_leg_token_propagates_between_transformers();
    test_chained_transformers_rewrite_the_units();

    test_symbolic_junction_collapses();
    test_kept_figure_under_another_token_is_split();
    test_kept_figure_under_its_own_token_keeps_the_units();
    test_symbolic_junction_without_reset_refused();
    test_reset_scope_program_mismatch_refused();
    test_reset_scope_program_only_admits();
    test_reset_scope_discriminator_admits();
    test_reset_scope_empty_discriminator_admits();
    test_reset_scope_discriminator_mismatch_refused();
    test_reset_scope_does_not_vouch_for_a_foreign_survivor();
    test_reset_scope_discriminator_does_not_vouch_for_a_foreign_survivor();
    test_reset_scope_vouches_for_both_legs_in_scope();
    test_reset_witness_same_ledger_admits();
    test_reset_witness_other_ledger_refused();
    test_reset_witness_ledger_written_between_refused();
    test_reset_witness_unknown_write_between_refused();
    test_reset_witness_port_without_writable_admits();
    test_reset_witness_unknown_consumer_ledger_refused();
    test_reset_witness_consumer_slot_out_of_range_refused();
    test_reset_witness_unknown_declared_ledger_refused();
    test_reset_witness_second_entry_admits();
    test_scoped_reset_establishes_no_known_balance();
    test_scoped_reset_drops_a_known_balance();
    test_undeclared_write_drops_a_known_balance();
    test_a_write_drops_every_domain_of_the_account();
    test_declaring_instruction_write_keeps_its_own_reset();
    test_adopted_amount_arrives_with_its_value_kind();
    test_unscoped_reset_vouches_for_both_legs();
    test_native_pre_balance_zero_without_attestation_refused();
    test_native_pre_balance_zero_attested_admits();
    test_native_pre_balance_non_zero_refused();
    test_native_pre_balance_zero_without_mint_and_owner_admits();
    test_native_pre_balance_non_zero_without_mint_refused();
    test_token_pre_balance_zero_attested_admits();
    test_token_pre_balance_zero_without_attestation_refused();
    test_token_pre_balance_non_zero_refused();
    test_attested_zero_vouches_only_in_its_own_domain();
    test_attested_empty_account_admits_without_reset();
    test_attested_empty_account_without_mint_and_owner_admits();
    test_attested_non_empty_account_refused_without_reset();
    test_attested_empty_account_depositor_refused();
    test_attested_empty_account_seeds_known_zero_balance();
    test_drain_without_attestation_stays_symbolic();
    test_unaccounted_depositor_port_refused();
    test_zero_amount_port_is_not_a_depositor();
    test_unaccounted_depositor_writable_refused();
    test_incomplete_writable_list_refused();
    test_declined_junction_stops_the_scan();
    test_reset_after_the_junction_refused();
    test_reset_before_the_junction_admits();
    test_own_reset_does_not_vouch_for_its_own_drain();
    test_upstream_reset_vouches_for_downstream_drain();
    test_unbounded_symbolic_fill_refused();
    test_unbounded_symbolic_fill_vouched_far_side_collapses();
    test_numeric_far_side_collapses();
    test_exact_relay_symbolic_far_side_refused();
    test_exact_relay_symbolic_far_side_vouched_collapses();
    test_exact_relay_numeric_far_side_collapses();
    test_folded_instruction_still_stops_the_scan();
    test_folding_choice_does_not_change_the_junction_verdict();
    test_late_survivor_chain_collapses();
    test_depositor_between_the_two_legs_refused();

    test_reset_makes_a_drain_concrete();
    test_intervening_write_invalidates_a_known_balance();
    test_absent_reset_value_reads_as_zero();
    test_creation_marker_does_not_survive_an_exact_relay();
    test_creation_marker_does_not_survive_a_symbolic_junction();
    test_close_to_a_third_party_keeps_its_screen();
    test_close_to_the_device_signer_still_hides();
    test_repeated_idempotent_create_keeps_a_known_zero();
    test_mintless_attestation_after_a_deposit_establishes_nothing();
    test_both_resets_of_one_instruction_hold();
    test_inapplicable_reset_drops_a_known_balance();
    test_reset_without_domain_drops_a_known_balance();
    test_pre_balance_zero_reset_after_a_deposit_establishes_nothing();
    test_native_pre_balance_zero_reset_after_a_deposit_establishes_nothing();
    test_output_balance_port_stays_symbolic();

    test_active_when_mint_predicate_match();
    test_active_when_mint_predicate_mismatch();
    test_active_when_mint_predicate_no_mint();
    test_active_when_excluded_port_breaks_merge();
    test_active_when_mint_predicate_unread_token();
    test_active_when_mint_predicate_unread_direct_token();
    test_active_when_mint_predicate_native_port_decides();
    test_port_with_unset_account_is_inactive();
    test_active_when_evaluated_false_outranks_unread();
    test_active_when_held_and_unread_is_unread();
    test_active_when_created_looks_backwards();
    test_active_when_created_unread_marker();
    test_active_when_created_unread_direct_marker();
    test_active_when_created_inherits_unread_port();
    test_merge_refused_after_a_port_is_excluded();
    test_hide_refused_on_a_pinned_instruction();
    test_unread_port_amount_pins_its_instruction();
    test_inactive_port_with_unread_amount_stays_inactive();
    test_unread_reset_value_vouches_for_no_account();
    test_hide_applies_when_the_lost_port_was_decided();
    test_hide_account_used_elsewhere_skips_unknown_slot();
    test_intent_less_removal_needs_empty_ports();
    test_intent_less_removal_refused_on_a_pinned_instruction();
    test_active_when_truncated_mint_predicate();
    test_active_when_unknown_opcode();
    test_active_when_is_signer();
    test_active_when_account_used_elsewhere();

    test_hide_created_in_transaction_hides();
    test_hide_rule_fails_stays_visible();
    test_hide_or_across_rule_sets();
    test_hide_and_within_rule_set();
    test_hide_unresolved_target_stays_visible();
    test_hide_account_effects_no_survivor_stays_visible();
    test_hide_account_effects_value_flow_needs_a_hand_off();
    test_hide_account_effects_hand_off_needs_every_merged_instruction_later();
    test_hide_account_effects_drain_beside_covered_credit_stays_visible();
    test_hide_account_effects_zero_leg_has_no_direction();
    test_hide_account_effects_amount_mismatch_stays_visible();
    test_hide_account_effects_unread_token_stays_visible();
    test_hide_account_effects_symbolic_hidden_stays_visible();
    test_hide_account_effects_symbolic_survivor_stays_visible();
    test_hide_account_effects_mint_binding();
    test_hide_account_effects_owner_binding();
    test_hide_account_effects_owner_binding_after_merge();
    test_hide_account_effects_owner_binding_unset_field();
    test_account_field_several_values_shows_no_account();
    test_hide_account_effects_scoped_reset();
    test_hide_account_effects_reset_domain();
    test_hide_account_effects_scoped_reset_port();
    test_hide_account_effects_witnessed_reset();
    test_hide_account_effects_represented_not_covered();
    test_hide_account_effects_no_effect_represented_hides();
    test_hide_account_effects_coverer_hidden_earlier();
    test_hide_retracted_when_its_witness_is_hidden_later();
    test_hide_survives_on_any_witness_still_standing();
    test_hide_second_rule_set_survives_the_retract_pass();
    test_retracted_hide_covers_the_instruction_below_it();
    test_hide_is_signer_ignores_owner_binding();
    test_active_when_is_signer_owner_binding_not_yet_in_effect();
    test_hide_is_another_signer();
    test_is_another_signer_counts_bound_cosigner();

    test_active_when_multiple_predicates_anded();
    test_hide_created_ignores_excluded_port();
    test_hide_applies_to_merge_survivor();

    test_declared_hidden_instruction_is_dropped();
    test_declared_hidden_instruction_still_stops_the_scan();
    test_declared_hidden_instruction_reset_still_admits();
    test_declared_hidden_instruction_covers_nothing();

    test_full_display_keeps_an_exact_relay();
    test_full_display_keeps_a_symbolic_junction();
    test_full_display_keeps_a_hidden_instruction();
    test_full_display_still_drops_an_intent_less_instruction();
    test_full_display_still_excludes_an_inactive_port();
    printf("  All passed!\n");
    return 0;
}
