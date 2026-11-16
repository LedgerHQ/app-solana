#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "sol/offchain_message_signing.h"
#include "sol/pubkey.h"

#define HASH_SIZE      32
#define BLOCKHASH_SIZE HASH_SIZE

typedef struct Parser {
    const uint8_t *buffer;
    size_t buffer_length;
} Parser;

enum Option {
    OptionNone,
    OptionSome,
};

typedef struct SizedString {
    uint64_t length;
    // TODO: This can technically contain UTF-8. Need to figure out a
    // nano-s-compatible strategy for dealing with non-ASCII chars...
    const char *string;
} SizedString;

typedef struct Hash {
    uint8_t data[HASH_SIZE];
} Hash;
typedef struct Hash Blockhash;

typedef struct Instruction {
    uint8_t program_id_index;
    const uint8_t *accounts;
    size_t accounts_length;
    const uint8_t *data;
    size_t data_length;
} Instruction;

typedef struct PubkeysHeader {
    uint8_t num_required_signatures;
    uint8_t num_readonly_signed_accounts;
    uint8_t num_readonly_unsigned_accounts;
    uint16_t pubkeys_length;
} PubkeysHeader;

typedef enum MessageVersion {
    MessageVersionLegacy,
    MessageVersion0,
    MessageVersion1,
} MessageVersion;

// Fee and resource settings of a V1 message. A value is valid only when its flag is set.
typedef struct TransactionConfig {
    bool has_priority_fee;
    uint64_t priority_fee_lamports;
    bool has_compute_unit_limit;
    uint32_t compute_unit_limit;
    bool has_loaded_accounts_data_size_limit;
    uint32_t loaded_accounts_data_size_limit;
    bool has_heap_size;
    uint32_t heap_size;
} TransactionConfig;

typedef struct MessageHeader {
    MessageVersion version;
    PubkeysHeader pubkeys_header;
    const Pubkey *pubkeys;
    const Blockhash *blockhash;
    size_t instructions_length;
    TransactionConfig config;
    // V1 only: the instructions_length headers that come before the instruction payloads
    const uint8_t *instruction_headers;
} MessageHeader;

// Reads the instructions of a message of any version, in order
typedef struct InstructionIterator {
    const MessageHeader *header;
    Parser parser;
    size_t next_instruction_index;
} InstructionIterator;

static inline int parser_is_empty(Parser *parser) {
    return parser->buffer_length == 0;
}

int parse_u8(Parser *parser, uint8_t *value);

int parse_u32(Parser *parser, uint32_t *value);

int parse_u64(Parser *parser, uint64_t *value);

int parse_i64(Parser *parser, int64_t *value);

int parse_length(Parser *parser, size_t *value);

int parse_option(Parser *parser, enum Option *value);

int parse_sized_string(Parser *parser, SizedString *string);

int parse_pubkey(Parser *parser, const Pubkey **pubkey);

int parse_pubkeys_header(Parser *parser, PubkeysHeader *header);

int parse_pubkeys(Parser *parser, PubkeysHeader *header, const Pubkey **pubkeys);

int parse_blockhash(Parser *parser, const Hash **hash);
#define parse_blockhash parse_hash

// Returns true when the message starts with a version byte that the application does not support
bool message_has_unsupported_version(const uint8_t *message, size_t message_length);

// Parses the header of a message of any version. The parser stops at the start of the
// instructions section.
int parse_message_header(Parser *parser, MessageHeader *header);

int parse_offchain_message_header(Parser *parser, OffchainMessageHeader *header);

// Parses one instruction of a legacy or v0 message. Messages of any version are read with the
// instruction iterator.
int parse_instruction(Parser *parser, Instruction *instruction);

// `instructions_section` and its length are the bytes that follow the parsed message header
void instruction_iterator_init(InstructionIterator *iterator,
                               const MessageHeader *header,
                               const uint8_t *instructions_section,
                               size_t instructions_section_length);

// Returns -1 when the instruction is malformed or when every instruction was already read
int instruction_iterator_next(InstructionIterator *iterator, Instruction *instruction);

// Reads the end of a message after its last instruction. `alt_table_count` gets the number of
// address lookup tables, which is 0 for every version except v0. Returns -1 when an instruction
// was not read or when bytes remain.
int instruction_iterator_finish(InstructionIterator *iterator, size_t *alt_table_count);

int skip_address_table_lookups(Parser *parser, size_t *table_count);

// Resolves the global account index of an ALT-loaded account of a v0 message to the 32-byte ALT
// address and the entry index in that ALT. `transaction` is the full serialized message, and
// `*out_alt_address` is a borrowed pointer into it. Returns 0, or non-zero when the message is not
// v0 or is malformed, or when the index is static or past the loaded range.
int resolve_alt_loaded_index(const uint8_t *transaction,
                             size_t transaction_size,
                             uint16_t global_index,
                             const uint8_t **out_alt_address,
                             uint8_t *out_entry_index);

// Total number of writable ALT-loaded accounts of a v0 transaction:
// the sum of every address-table-lookup entry's writable index list. A legacy or V1
// message loads no account through an ALT and yields 0. Returns 0 on success, -1
// when the message is malformed.
int message_alt_writable_count(const uint8_t *transaction,
                               size_t transaction_size,
                               size_t *out_count);

// Whether the account at `global_index` in the resolved key ordering is writable.
// `alt_writable_count` comes from message_alt_writable_count and is only read for
// an ALT-loaded index (one at least the static pubkeys length), so a legacy caller
// may pass 0. An index beyond the loaded range is reported as not writable.
bool pubkey_index_is_writable(const MessageHeader *header,
                              size_t alt_writable_count,
                              uint16_t global_index);

// Whether the account at `global_index` in the resolved key ordering signs the
// message. Solana requires every signer among the static keys, so an ALT-loaded
// index is never a signer.
bool pubkey_index_is_signer(const MessageHeader *header, uint16_t global_index);
