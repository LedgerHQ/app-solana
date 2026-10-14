#include "sol/parser.h"
#include "util.h"

#define MESSAGE_VERSION_PREFIX     0x80
#define V1_INSTRUCTION_HEADER_SIZE 4

enum MessageVersionByte {
    MessageVersionByte0 = 0x80,
    MessageVersionByte1 = 0x81,
};

enum TransactionConfigMaskBits {
    TransactionConfigMaskPriorityFee = 0x03,
    TransactionConfigMaskComputeUnitLimit = 0x04,
    TransactionConfigMaskLoadedAccountsDataSizeLimit = 0x08,
    TransactionConfigMaskHeapSize = 0x10,
};

#define TRANSACTION_CONFIG_MASK_KNOWN_BITS                                       \
    (TransactionConfigMaskPriorityFee | TransactionConfigMaskComputeUnitLimit | \
     TransactionConfigMaskLoadedAccountsDataSizeLimit | TransactionConfigMaskHeapSize)

static int check_buffer_length(Parser *parser, size_t num) {
    return parser->buffer_length < num ? 1 : 0;
}

static void advance(Parser *parser, size_t num) {
    parser->buffer += num;
    parser->buffer_length -= num;
}

int parse_u8(Parser *parser, uint8_t *value) {
    BAIL_IF(check_buffer_length(parser, 1));
    *value = *parser->buffer;
    advance(parser, 1);
    return 0;
}

static int parse_u16(Parser *parser, uint16_t *value) {
    uint8_t lower, upper;
    BAIL_IF(parse_u8(parser, &lower));
    BAIL_IF(parse_u8(parser, &upper));
    *value = lower + ((uint16_t) upper << 8);
    return 0;
}

int parse_u32(Parser *parser, uint32_t *value) {
    uint16_t lower, upper;
    BAIL_IF(parse_u16(parser, &lower));
    BAIL_IF(parse_u16(parser, &upper));
    *value = lower + ((uint32_t) upper << 16);
    return 0;
}

int parse_u64(Parser *parser, uint64_t *value) {
    BAIL_IF(check_buffer_length(parser, 8));
    uint32_t lower, upper;
    BAIL_IF(parse_u32(parser, &lower));
    BAIL_IF(parse_u32(parser, &upper));
    *value = lower + ((uint64_t) upper << 32);
    return 0;
}

int parse_i64(Parser *parser, int64_t *value) {
    uint64_t *as_u64 = (uint64_t *) value;
    return parse_u64(parser, as_u64);
}

int parse_length(Parser *parser, size_t *value) {
    uint8_t value_u8;
    BAIL_IF(parse_u8(parser, &value_u8));
    *value = value_u8 & 0x7f;

    if (value_u8 & 0x80) {
        BAIL_IF(parse_u8(parser, &value_u8));
        *value = ((value_u8 & 0x7f) << 7) | *value;
        if (value_u8 & 0x80) {
            BAIL_IF(parse_u8(parser, &value_u8));
            *value = ((value_u8 & 0x7f) << 14) | *value;
        }
    }
    return 0;
}

int parse_option(Parser *parser, enum Option *value) {
    uint8_t maybe_option;
    BAIL_IF(parse_u8(parser, &maybe_option));
    switch (maybe_option) {
        case OptionNone:
        case OptionSome:
            *value = (enum Option) maybe_option;
            return 0;
        default:
            break;
    }
    return 1;
}

int parse_sized_string(Parser *parser, SizedString *string) {
    BAIL_IF(parse_u64(parser, &string->length));
    BAIL_IF(string->length > SIZE_MAX);
    size_t len = (size_t) string->length;
    BAIL_IF(check_buffer_length(parser, len));
    string->string = (const char *) parser->buffer;
    advance(parser, len);
    return 0;
}

int parse_pubkey(Parser *parser, const Pubkey **pubkey) {
    BAIL_IF(check_buffer_length(parser, PUBKEY_SIZE));
    *pubkey = (const Pubkey *) parser->buffer;
    advance(parser, PUBKEY_SIZE);
    return 0;
}

int parse_pubkeys_header(Parser *parser, PubkeysHeader *header) {
    BAIL_IF(parse_u8(parser, &header->num_required_signatures));
    BAIL_IF(parse_u8(parser, &header->num_readonly_signed_accounts));
    BAIL_IF(parse_u8(parser, &header->num_readonly_unsigned_accounts));
    size_t pubkeys_length;
    BAIL_IF(parse_length(parser, &pubkeys_length));
    BAIL_IF(pubkeys_length > UINT16_MAX);
    header->pubkeys_length = (uint16_t) pubkeys_length;
    return 0;
}

int parse_pubkeys(Parser *parser, PubkeysHeader *header, const Pubkey **pubkeys) {
    BAIL_IF(parse_pubkeys_header(parser, header));
    size_t pubkeys_size = header->pubkeys_length * PUBKEY_SIZE;
    BAIL_IF(check_buffer_length(parser, pubkeys_size));
    *pubkeys = (const Pubkey *) parser->buffer;
    advance(parser, pubkeys_size);
    return 0;
}

int parse_pubkeys_with_len(Parser *parser, size_t num_pubkeys, const Pubkey **pubkeys) {
    size_t pubkeys_size = num_pubkeys * PUBKEY_SIZE;
    BAIL_IF(check_buffer_length(parser, pubkeys_size));
    *pubkeys = (const Pubkey *) parser->buffer;
    advance(parser, pubkeys_size);
    return 0;
}

int parse_hash(Parser *parser, const Hash **hash) {
    BAIL_IF(check_buffer_length(parser, HASH_SIZE));
    *hash = (const Hash *) parser->buffer;
    advance(parser, HASH_SIZE);
    return 0;
}

static int parse_version(Parser *parser, MessageVersion *version) {
    BAIL_IF(check_buffer_length(parser, 1));
    const uint8_t version_byte = *parser->buffer;
    if ((version_byte & MESSAGE_VERSION_PREFIX) == 0) {
        // A legacy message has no version byte, its first byte belongs to the header
        PRINTF("parse_version: legacy message\n");
        *version = MessageVersionLegacy;
    } else if (version_byte == MessageVersionByte0) {
        PRINTF("parse_version: v0 message\n");
        *version = MessageVersion0;
        advance(parser, 1);
    } else if (version_byte == MessageVersionByte1) {
        PRINTF("parse_version: V1 message\n");
        *version = MessageVersion1;
        advance(parser, 1);
    } else {
        PRINTF("parse_version: unsupported version byte 0x%02x\n", version_byte);
        return -1;
    }
    return 0;
}

bool message_has_unsupported_version(const uint8_t *message, size_t message_length) {
    Parser parser = {message, message_length};
    MessageVersion version;
    bool unsupported = (message_length > 0) && (parse_version(&parser, &version) != 0);
    PRINTF("message_has_unsupported_version: unsupported=%d\n", unsupported);
    return unsupported;
}

int parse_offchain_message_application_domain(Parser *parser,
                                              const OffchainMessageApplicationDomain **app_domain) {
    BAIL_IF(check_buffer_length(parser, OFFCHAIN_MESSAGE_APPLICATION_DOMAIN_LENGTH));
    *app_domain = (const OffchainMessageApplicationDomain *) parser->buffer;
    advance(parser, OFFCHAIN_MESSAGE_APPLICATION_DOMAIN_LENGTH);
    return 0;
}

// Checks that the signer and readonly counts fit in the account list
static bool pubkeys_header_is_valid(const PubkeysHeader *pubkeys_header) {
    PRINTF("pubkeys_header: signatures=%d readonly_signed=%d readonly_unsigned=%d pubkeys=%d\n",
           pubkeys_header->num_required_signatures,
           pubkeys_header->num_readonly_signed_accounts,
           pubkeys_header->num_readonly_unsigned_accounts,
           pubkeys_header->pubkeys_length);
    bool valid = true;
    if (pubkeys_header->num_required_signatures > pubkeys_header->pubkeys_length) {
        PRINTF("pubkeys_header: more signatures than accounts\n");
        valid = false;
    } else if (pubkeys_header->num_readonly_signed_accounts >
               pubkeys_header->num_required_signatures) {
        PRINTF("pubkeys_header: more readonly signers than signers\n");
        valid = false;
    } else if (pubkeys_header->num_readonly_unsigned_accounts >
               (pubkeys_header->pubkeys_length - pubkeys_header->num_required_signatures)) {
        PRINTF("pubkeys_header: more readonly unsigned accounts than unsigned accounts\n");
        valid = false;
    } else {
        PRINTF("pubkeys_header: valid\n");
    }
    return valid;
}

static int parse_legacy_and_v0_header(Parser *parser, MessageHeader *header) {
    PRINTF("parse_legacy_and_v0_header\n");
    BAIL_IF(parse_pubkeys_header(parser, &header->pubkeys_header));
    BAIL_IF(!pubkeys_header_is_valid(&header->pubkeys_header));
    BAIL_IF(
        parse_pubkeys_with_len(parser, header->pubkeys_header.pubkeys_length, &header->pubkeys));
    BAIL_IF(parse_blockhash(parser, &header->blockhash));
    BAIL_IF(parse_length(parser, &header->instructions_length));
    PRINTF("instructions_length=%u\n", header->instructions_length);
    return 0;
}

// Reads the config values present in `config_mask`, in the order of the mask bits
static int parse_transaction_config(Parser *parser,
                                    uint32_t config_mask,
                                    TransactionConfig *config) {
    PRINTF("parse_transaction_config: config_mask=0x%x\n", config_mask);
    // The size and the effect of an unknown config value are unknown
    if ((config_mask & ~TRANSACTION_CONFIG_MASK_KNOWN_BITS) != 0) {
        PRINTF("parse_transaction_config: unknown config mask bits\n");
        return -1;
    }
    uint32_t priority_fee_bits = config_mask & TransactionConfigMaskPriorityFee;
    if ((priority_fee_bits != 0) && (priority_fee_bits != TransactionConfigMaskPriorityFee)) {
        PRINTF("parse_transaction_config: only one of the two priority fee bits is set\n");
        return -1;
    }

    config->has_priority_fee = (priority_fee_bits == TransactionConfigMaskPriorityFee);
    if (config->has_priority_fee) {
        BAIL_IF(parse_u64(parser, &config->priority_fee_lamports));
        PRINTF("priority_fee_lamports=%llu\n", config->priority_fee_lamports);
    }
    config->has_compute_unit_limit = (config_mask & TransactionConfigMaskComputeUnitLimit) != 0;
    if (config->has_compute_unit_limit) {
        BAIL_IF(parse_u32(parser, &config->compute_unit_limit));
        PRINTF("compute_unit_limit=%u\n", config->compute_unit_limit);
    }
    config->has_loaded_accounts_data_size_limit =
        (config_mask & TransactionConfigMaskLoadedAccountsDataSizeLimit) != 0;
    if (config->has_loaded_accounts_data_size_limit) {
        BAIL_IF(parse_u32(parser, &config->loaded_accounts_data_size_limit));
        PRINTF("loaded_accounts_data_size_limit=%u\n", config->loaded_accounts_data_size_limit);
    }
    config->has_heap_size = (config_mask & TransactionConfigMaskHeapSize) != 0;
    if (config->has_heap_size) {
        BAIL_IF(parse_u32(parser, &config->heap_size));
        PRINTF("heap_size=%u\n", config->heap_size);
    }
    return 0;
}

static int parse_v1_header(Parser *parser, MessageHeader *header) {
    PRINTF("parse_v1_header\n");
    BAIL_IF(parse_u8(parser, &header->pubkeys_header.num_required_signatures));
    BAIL_IF(parse_u8(parser, &header->pubkeys_header.num_readonly_signed_accounts));
    BAIL_IF(parse_u8(parser, &header->pubkeys_header.num_readonly_unsigned_accounts));
    uint32_t config_mask;
    BAIL_IF(parse_u32(parser, &config_mask));
    BAIL_IF(parse_blockhash(parser, &header->blockhash));
    uint8_t instructions_length;
    BAIL_IF(parse_u8(parser, &instructions_length));
    header->instructions_length = instructions_length;
    uint8_t pubkeys_length;
    BAIL_IF(parse_u8(parser, &pubkeys_length));
    header->pubkeys_header.pubkeys_length = pubkeys_length;
    PRINTF("instructions_length=%u pubkeys_length=%d\n",
           header->instructions_length,
           header->pubkeys_header.pubkeys_length);
    BAIL_IF(!pubkeys_header_is_valid(&header->pubkeys_header));
    BAIL_IF(
        parse_pubkeys_with_len(parser, header->pubkeys_header.pubkeys_length, &header->pubkeys));
    BAIL_IF(parse_transaction_config(parser, config_mask, &header->config));

    size_t instruction_headers_size = header->instructions_length * V1_INSTRUCTION_HEADER_SIZE;
    BAIL_IF(check_buffer_length(parser, instruction_headers_size));
    header->instruction_headers = parser->buffer;
    advance(parser, instruction_headers_size);
    PRINTF("instruction_headers=%.*H\n", instruction_headers_size, header->instruction_headers);
    return 0;
}

int parse_message_header(Parser *parser, MessageHeader *header) {
    memset(header, 0, sizeof(*header));
    BAIL_IF(parse_version(parser, &header->version));
    if (header->version == MessageVersion1) {
        BAIL_IF(parse_v1_header(parser, header));
    } else {
        BAIL_IF(parse_legacy_and_v0_header(parser, header));
    }
    return 0;
}

int parse_offchain_message_header(Parser *parser, OffchainMessageHeader *header) {
    const size_t domain_len = OFFCHAIN_MESSAGE_SIGNING_DOMAIN_LENGTH;
    int res = check_offchain_signing_domain(parser->buffer, parser->buffer_length);
    if (res != 0) {
        return res;
    }
    advance(parser, domain_len);  // Signing domain - 16 bytes

    BAIL_IF(parse_u8(parser, &header->version));

    if (header->version == 0) {
        // V0: parse application domain and format
        BAIL_IF(parse_offchain_message_application_domain(parser, &header->application_domain));
        BAIL_IF(parse_u8(parser, &header->format));
    } else {
        // V1+: no application domain or format
        header->application_domain = NULL;
        header->format = 0;  // unused for V1
    }

    uint8_t signers_length = 0;
    BAIL_IF(parse_u8(parser, &signers_length));
    header->signers_length = signers_length;
    BAIL_IF(parse_pubkeys_with_len(parser, header->signers_length, &header->signers));

    // V1+: enforce strict ascending lexicographic order on signers (implies uniqueness)
    if (header->version >= 1) {
        for (size_t i = 1; i < header->signers_length; i++) {
            if (memcmp(&header->signers[i - 1], &header->signers[i], PUBKEY_SIZE) >= 0) {
                return -1;
            }
        }
    }

    if (header->version == 0) {
        uint16_t msg_length = 0;
        BAIL_IF(parse_u16(parser, &msg_length));  // V0: explicit message length
        header->length = msg_length;
    } else {
        // V1+: no length prefix, content is the trailing bytes
        header->length = parser->buffer_length;
    }
    return 0;
}

static int parse_data(Parser *parser, const uint8_t **data, size_t *data_length) {
    BAIL_IF(parse_length(parser, data_length));
    BAIL_IF(check_buffer_length(parser, *data_length));
    *data = parser->buffer;
    advance(parser, *data_length);
    return 0;
}

int skip_address_table_lookups(Parser *parser, size_t *table_count) {
    size_t num_tables;
    BAIL_IF(parse_length(parser, &num_tables));
    PRINTF("skip_address_table_lookups: num_tables=%u\n", num_tables);
    *table_count = num_tables;
    for (size_t i = 0; i < num_tables; i++) {
        // account_key: 32 bytes
        BAIL_IF(check_buffer_length(parser, PUBKEY_SIZE));
        advance(parser, PUBKEY_SIZE);
        // writable_indexes: compact-u16 length + N bytes
        size_t num_writable;
        BAIL_IF(parse_length(parser, &num_writable));
        BAIL_IF(check_buffer_length(parser, num_writable));
        advance(parser, num_writable);
        // readonly_indexes: compact-u16 length + N bytes
        size_t num_readonly;
        BAIL_IF(parse_length(parser, &num_readonly));
        BAIL_IF(check_buffer_length(parser, num_readonly));
        advance(parser, num_readonly);
    }
    return 0;
}

// Parse one address-table-lookup entry, advancing the parser past it and
// exposing borrowed pointers to its ALT account key and its writable/readonly
// index lists. Every out-pointer references bytes inside the parser buffer.
static int parse_alt_table(Parser *parser,
                           const uint8_t **alt_address,
                           const uint8_t **writable_indexes,
                           size_t *num_writable,
                           const uint8_t **readonly_indexes,
                           size_t *num_readonly) {
    // ALT account key: the 32-byte address of the on-chain lookup table.
    BAIL_IF(check_buffer_length(parser, PUBKEY_SIZE));
    *alt_address = parser->buffer;
    advance(parser, PUBKEY_SIZE);

    // Writable index list: compact-u16 count followed by that many 1-byte entries.
    BAIL_IF(parse_length(parser, num_writable));
    BAIL_IF(check_buffer_length(parser, *num_writable));
    *writable_indexes = parser->buffer;
    advance(parser, *num_writable);

    // Readonly index list: same layout, immediately after the writable list.
    BAIL_IF(parse_length(parser, num_readonly));
    BAIL_IF(check_buffer_length(parser, *num_readonly));
    *readonly_indexes = parser->buffer;
    advance(parser, *num_readonly);

    PRINTF("parse_alt_table: alt_address=%.*H num_writable=%d num_readonly=%d\n",
           PUBKEY_SIZE,
           *alt_address,
           *num_writable,
           *num_readonly);
    return 0;
}

// Position a parser on a message's address-table-lookup section, and hand back the header
// along the way. Returns 0, -1 when the message is malformed.
static int seek_alt_section(const uint8_t *transaction,
                            size_t transaction_size,
                            MessageHeader *header,
                            Parser *section) {
    // The section is the last part of a v0 body, with no offset to it, so the only way
    // there is to parse every instruction and stop where they end. Other versions have no
    // section at all, which the caller detects from the header rather than from here.
    Parser parser = {transaction, transaction_size};
    BAIL_IF(parse_message_header(&parser, header));
    InstructionIterator iterator;
    instruction_iterator_init(&iterator, header, parser.buffer, parser.buffer_length);
    for (size_t i = 0; i < header->instructions_length; i++) {
        Instruction instruction;
        BAIL_IF(instruction_iterator_next(&iterator, &instruction));
    }
    section->buffer = iterator.parser.buffer;
    section->buffer_length = iterator.parser.buffer_length;
    PRINTF("seek_alt_section: reached ALT section, remaining_bytes=%d\n",
           (int) iterator.parser.buffer_length);
    return 0;
}

// Total the writable index lists of every ALT table. `section` must already be positioned
// on the lookup section, and is consumed. Returns 0, -1 when the section is malformed.
static int sum_alt_writable_indexes(Parser *section, size_t *out_count) {
    // The total is what splits the loaded key range: every writable loaded account is
    // ordered before every readonly one, so this sum is the boundary between them.
    size_t table_count;
    BAIL_IF(parse_length(section, &table_count));
    PRINTF("sum_alt_writable_indexes: table_count=%d\n", (int) table_count);
    *out_count = 0;
    for (size_t i = 0; i < table_count; i++) {
        const uint8_t *alt_address;
        const uint8_t *writable_indexes;
        size_t num_writable;
        const uint8_t *readonly_indexes;
        size_t num_readonly;
        BAIL_IF(parse_alt_table(section,
                                &alt_address,
                                &writable_indexes,
                                &num_writable,
                                &readonly_indexes,
                                &num_readonly));
        *out_count += num_writable;
    }
    PRINTF("sum_alt_writable_indexes: total_writable=%d\n", (int) *out_count);
    return 0;
}

int message_alt_writable_count(const uint8_t *transaction,
                               size_t transaction_size,
                               size_t *out_count) {
    MessageHeader header;
    Parser section;
    if (seek_alt_section(transaction, transaction_size, &header, &section) != 0) {
        PRINTF("message_alt_writable_count: malformed message\n");
        return -1;
    }
    int status;
    if (header.version == MessageVersion0) {
        status = sum_alt_writable_indexes(&section, out_count);
        PRINTF("message_alt_writable_count: status=%d\n", status);
    } else {
        PRINTF("message_alt_writable_count: version %d loads no ALT account\n", header.version);
        *out_count = 0;
        status = 0;
    }
    return status;
}

bool pubkey_index_is_writable(const MessageHeader *header,
                              size_t alt_writable_count,
                              uint16_t global_index) {
    // Nothing marks an account writable individually. The resolved key list is ordered in
    // three blocks — signers, static non-signers, ALT-loaded — each holding its writable
    // accounts before its readonly ones, so an index is judged by where it falls.
    bool writable;
    if (global_index < header->pubkeys_header.num_required_signatures) {
        writable = (global_index < header->pubkeys_header.num_required_signatures -
                                       header->pubkeys_header.num_readonly_signed_accounts);
        PRINTF("pubkey_index_is_writable: index=%d signer, writable=%d\n", global_index, writable);
    } else if (global_index < header->pubkeys_header.pubkeys_length) {
        writable = (global_index < header->pubkeys_header.pubkeys_length -
                                       header->pubkeys_header.num_readonly_unsigned_accounts);
        PRINTF("pubkey_index_is_writable: index=%d static, writable=%d\n", global_index, writable);
    } else {
        // Past the static keys the count does the splitting, and an index past every loaded
        // account falls out here as readonly too.
        size_t loaded_index = global_index - header->pubkeys_header.pubkeys_length;
        writable = (loaded_index < alt_writable_count);
        PRINTF("pubkey_index_is_writable: index=%d loaded, writable=%d\n", global_index, writable);
    }
    return writable;
}

bool pubkey_index_is_signer(const MessageHeader *header, uint16_t global_index) {
    // The resolved key list opens with the signers, so the index alone decides.
    bool signer = (global_index < header->pubkeys_header.num_required_signatures);
    PRINTF("pubkey_index_is_signer: index=%d signer=%d\n", global_index, signer);
    return signer;
}

int resolve_alt_loaded_index(const uint8_t *transaction,
                             size_t transaction_size,
                             uint16_t global_index,
                             const uint8_t **out_alt_address,
                             uint8_t *out_entry_index) {
    MessageHeader header;
    Parser section;
    BAIL_IF(seek_alt_section(transaction, transaction_size, &header, &section));
    PRINTF("resolve_alt_loaded_index: global_index=%d pubkeys_length=%d version=%d\n",
           global_index,
           header.pubkeys_header.pubkeys_length,
           header.version);

    // ALT-loaded accounts only exist in v0 transactions, and only
    // for global indices beyond the statically listed keys.
    BAIL_IF(header.version != MessageVersion0);
    BAIL_IF(global_index < header.pubkeys_header.pubkeys_length);

    // The resolved key ordering places every writable loaded account (across
    // tables in order, each table's writable indices in order) before every
    // readonly loaded account. A readonly position must therefore be offset
    // past the total writable count.
    size_t loaded_index = global_index - header.pubkeys_header.pubkeys_length;
    // Capture the ALT section bounds so each scan below starts from a fresh parser
    // over the exact same bytes.
    const uint8_t *section_start = section.buffer;
    size_t section_length = section.buffer_length;

    size_t total_writable;
    Parser count_scan = {section_start, section_length};
    BAIL_IF(sum_alt_writable_indexes(&count_scan, &total_writable));

    bool want_writable = (loaded_index < total_writable);
    size_t target;
    if (want_writable) {
        target = loaded_index;
    } else {
        target = loaded_index - total_writable;
    }
    PRINTF(
        "resolve_alt_loaded_index: loaded_index=%d total_writable=%d want_writable=%d target=%d\n",
        loaded_index,
        total_writable,
        want_writable,
        target);

    // Second scan: replay the same tables and consume entries from the selected
    // list (writable or readonly) until the target position lands inside a table.
    Parser scan = {section_start, section_length};
    size_t table_count;
    BAIL_IF(parse_length(&scan, &table_count));
    for (size_t i = 0; i < table_count; i++) {
        const uint8_t *alt_address;
        const uint8_t *writable_indexes;
        size_t num_writable;
        const uint8_t *readonly_indexes;
        size_t num_readonly;
        BAIL_IF(parse_alt_table(&scan,
                                &alt_address,
                                &writable_indexes,
                                &num_writable,
                                &readonly_indexes,
                                &num_readonly));
        // Select the index list this table contributes to the chosen block.
        const uint8_t *entry_list;
        size_t entry_count;
        if (want_writable) {
            entry_list = writable_indexes;
            entry_count = num_writable;
        } else {
            entry_list = readonly_indexes;
            entry_count = num_readonly;
        }
        // Target falls in this table: the entry byte is the ALT slot to resolve.
        if (target < entry_count) {
            *out_alt_address = alt_address;
            *out_entry_index = entry_list[target];
            PRINTF("resolve_alt_loaded_index: hit table %d, entry_index=%d\n",
                   i,
                   entry_list[target]);
            return 0;
        }
        target -= entry_count;
    }

    PRINTF("resolve_alt_loaded_index: global index %u beyond loaded range\n", global_index);
    return -1;
}

int parse_instruction(Parser *parser, Instruction *instruction) {
    BAIL_IF(parse_u8(parser, &instruction->program_id_index));
    BAIL_IF(parse_data(parser, &instruction->accounts, &instruction->accounts_length));
    BAIL_IF(parse_data(parser, &instruction->data, &instruction->data_length));
    return 0;
}

void instruction_iterator_init(InstructionIterator *iterator,
                               const MessageHeader *header,
                               const uint8_t *instructions_section,
                               size_t instructions_section_length) {
    iterator->header = header;
    iterator->parser.buffer = instructions_section;
    iterator->parser.buffer_length = instructions_section_length;
    iterator->next_instruction_index = 0;
    PRINTF("instruction_iterator_init: version=%d instructions_length=%u section_length=%u\n",
           header->version,
           header->instructions_length,
           instructions_section_length);
}

// Reads the accounts and the data that `instruction_header` announces from the payloads
static int parse_v1_instruction(Parser *payloads,
                                const uint8_t *instruction_header,
                                Instruction *instruction) {
    Parser header_parser = {instruction_header, V1_INSTRUCTION_HEADER_SIZE};
    uint8_t accounts_length;
    uint16_t data_length;
    BAIL_IF(parse_u8(&header_parser, &instruction->program_id_index));
    BAIL_IF(parse_u8(&header_parser, &accounts_length));
    BAIL_IF(parse_u16(&header_parser, &data_length));
    PRINTF("parse_v1_instruction: program_id_index=%d accounts_length=%d data_length=%d\n",
           instruction->program_id_index,
           accounts_length,
           data_length);

    BAIL_IF(check_buffer_length(payloads, accounts_length));
    instruction->accounts = payloads->buffer;
    instruction->accounts_length = accounts_length;
    advance(payloads, accounts_length);

    BAIL_IF(check_buffer_length(payloads, data_length));
    instruction->data = payloads->buffer;
    instruction->data_length = data_length;
    advance(payloads, data_length);
    return 0;
}

int instruction_iterator_next(InstructionIterator *iterator, Instruction *instruction) {
    if (iterator->next_instruction_index >= iterator->header->instructions_length) {
        PRINTF("instruction_iterator_next: the %u instructions were already read\n",
               iterator->header->instructions_length);
        return -1;
    }
    PRINTF("instruction_iterator_next: instruction %u\n", iterator->next_instruction_index);
    if (iterator->header->version == MessageVersion1) {
        if (parse_v1_instruction(&iterator->parser,
                                 iterator->header->instruction_headers +
                                     (iterator->next_instruction_index * V1_INSTRUCTION_HEADER_SIZE),
                                 instruction) != 0) {
            PRINTF("instruction_iterator_next: malformed V1 instruction\n");
            return -1;
        }
    } else {
        if (parse_instruction(&iterator->parser, instruction) != 0) {
            PRINTF("instruction_iterator_next: malformed instruction\n");
            return -1;
        }
    }
    iterator->next_instruction_index++;
    return 0;
}

int instruction_iterator_finish(InstructionIterator *iterator, size_t *alt_table_count) {
    if (iterator->next_instruction_index != iterator->header->instructions_length) {
        PRINTF("instruction_iterator_finish: %u of %u instructions read\n",
               iterator->next_instruction_index,
               iterator->header->instructions_length);
        return -1;
    }
    *alt_table_count = 0;
    if (iterator->header->version == MessageVersion0) {
        PRINTF("instruction_iterator_finish: reading the address lookup tables\n");
        if (skip_address_table_lookups(&iterator->parser, alt_table_count) != 0) {
            PRINTF("instruction_iterator_finish: malformed address lookup tables\n");
            return -1;
        }
    } else {
        PRINTF("instruction_iterator_finish: version %d has no address lookup tables\n",
               iterator->header->version);
    }
    if (!parser_is_empty(&iterator->parser)) {
        PRINTF("instruction_iterator_finish: %u trailing bytes\n",
               iterator->parser.buffer_length);
        return -1;
    }
    return 0;
}
