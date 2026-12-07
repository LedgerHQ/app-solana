#include <string.h>

#include "cs_instruction_template.h"
#include "cs_substructure.h"
#include "app_mem_utils.h"
#include "os_print.h"

// =============================================================================
// Module-global table
// =============================================================================

typedef struct cs_instruction_template_table_s {
    cs_instruction_template_t *builder;     // heap, non-NULL while a template is in flight
    cs_instruction_template_t **committed;  // demand-grown array of template pointers
    size_t committed_count;
} cs_instruction_template_table_t;

static cs_instruction_template_table_t *G_template_table = NULL;

static void free_stored_value(cs_stored_value_t *value) {
    if (value->payload != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &value->payload);
    }
    value->payload_size = 0;
}

static void free_port_owned_buffers(cs_value_flow_port_t *port) {
    if (port->account_candidates != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &port->account_candidates);
    }
    if (port->active_when != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &port->active_when);
    }
    free_stored_value(&port->amount.value);
    free_stored_value(&port->token.value);
}

static void free_hide_rule_owned_buffers(cs_hide_rule_t *rule) {
    free_stored_value(&rule->target);
}

static void free_account_reset_owned_buffers(cs_account_reset_t *reset) {
    free_stored_value(&reset->reset_value.value);
    free_stored_value(&reset->token.value);
    for (size_t d = 0; d < reset->scope.consumer_count; d++) {
        if (reset->scope.consumers[d].discriminator != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &reset->scope.consumers[d].discriminator);
        }
    }
    if (reset->scope.consumers != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &reset->scope.consumers);
    }
    reset->scope.consumer_count = 0;
}

// Free every heap buffer a template owns; leaves the template block itself intact.
static void free_template_owned_buffers(cs_instruction_template_t *template) {
    if (template == NULL) {
        return;
    }
    if (template->discriminator != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->discriminator);
    }
    if (template->idl_type_pool != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->idl_type_pool);
    }
    if (template->operation_type != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->operation_type);
    }
    if (template->program_name != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->program_name);
    }
    // Free each field's owned buffers before the field array itself (two-level).
    for (size_t f = 0; f < template->display_field_count; f++) {
        if (template->display_fields[f].name != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &template->display_fields[f].name);
        }
        if (template->display_fields[f].source == CS_VALUE_SOURCE_ARGUMENT_PATH &&
            template->display_fields[f].argument.path != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &template->display_fields[f].argument.path);
        }
        if (template->display_fields[f].source == CS_VALUE_SOURCE_CONSTANT &&
            template->display_fields[f].constant.address != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &template->display_fields[f].constant.address);
        }
        if (template->display_fields[f].source == CS_VALUE_SOURCE_ARGUMENT_PATH &&
            template->display_fields[f].argument.param_type == CS_PARAM_TYPE_UNIT &&
            template->display_fields[f].argument.format.unit.symbol != NULL) {
            APP_MEM_FREE_AND_NULL(
                (void **) &template->display_fields[f].argument.format.unit.symbol);
        }
        if (template->display_fields[f].source == CS_VALUE_SOURCE_ARGUMENT_PATH &&
            template->display_fields[f].argument.param_type == CS_PARAM_TYPE_AMOUNT &&
            template->display_fields[f].argument.format.amount.max_label != NULL) {
            APP_MEM_FREE_AND_NULL(
                (void **) &template->display_fields[f].argument.format.amount.max_label);
        }
        if (template->display_fields[f].source == CS_VALUE_SOURCE_ARGUMENT_PATH &&
            template->display_fields[f].argument.param_type == CS_PARAM_TYPE_TOKEN_AMOUNT) {
            if (template->display_fields[f].argument.format.token_amount.max_label != NULL) {
                APP_MEM_FREE_AND_NULL(
                    (void **) &template->display_fields[f].argument.format.token_amount.max_label);
            }
            if (template->display_fields[f].argument.format.token_amount.has_decimals &&
                template->display_fields[f].argument.format.token_amount.decimals.source ==
                    CS_VALUE_SOURCE_ARGUMENT_PATH &&
                template->display_fields[f].argument.format.token_amount.decimals.argument.path !=
                    NULL) {
                APP_MEM_FREE_AND_NULL((void **) &template->display_fields[f]
                                          .argument.format.token_amount.decimals.argument.path);
            }
        }
    }
    if (template->display_fields != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->display_fields);
    }
    template->display_field_count = 0;

    // Merge-engine substructures: free each entry's owned buffers before its array.
    for (size_t p = 0; p < template->port_count; p++) {
        free_port_owned_buffers(&template->ports[p]);
    }
    if (template->ports != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->ports);
    }
    template->port_count = 0;

    for (size_t h = 0; h < template->hide_rule_count; h++) {
        free_hide_rule_owned_buffers(&template->hide_rules[h]);
    }
    if (template->hide_rules != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->hide_rules);
    }
    template->hide_rule_count = 0;

    for (size_t r = 0; r < template->account_reset_count; r++) {
        free_account_reset_owned_buffers(&template->account_resets[r]);
    }
    if (template->account_resets != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &template->account_resets);
    }
    template->account_reset_count = 0;

    free_stored_value(&template->owner_assoc_owner);
    cs_account_schema_free(&template->account_schema);
    template->has_account_schema = false;
}

// Grow the builder's display-field array by one zeroed slot and return it, or
// NULL on allocation failure (the existing array is left intact).
static cs_display_field_t *append_display_field(cs_instruction_template_t *builder) {
    cs_display_field_t *grown = APP_MEM_REALLOC(
        builder->display_fields,
        (builder->display_field_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        PRINTF("cs_instruction_template: display field array growth failed\n");
        return NULL;
    }
    builder->display_fields = grown;
    cs_display_field_t *slot = &builder->display_fields[builder->display_field_count];
    memset(slot, 0, sizeof(*slot));
    builder->display_field_count++;
    return slot;
}

// Deep-copy a borrowed VALUE into template-owned heap. On alloc failure the dst
// payload stays NULL, so the caller's teardown is a no-op for it.
static int copy_stored_value(cs_stored_value_t *dst,
                             uint8_t source,
                             const uint8_t *payload,
                             size_t payload_size) {
    dst->source = source;
    dst->payload = NULL;
    dst->payload_size = 0;
    if (payload_size > 0) {
        if (!APP_MEM_CALLOC((void **) &dst->payload, payload_size)) {
            PRINTF("cs_instruction_template: stored value allocation failed (%d bytes)\n",
                   (int) payload_size);
            return -1;
        }
        memcpy(dst->payload, payload, payload_size);
        dst->payload_size = payload_size;
    }
    return 0;
}

static int copy_amount_value(cs_amount_value_t *dst, const cs_amount_value_t *source) {
    dst->kind = source->kind;
    dst->has_value = source->has_value;
    if (source->has_value) {
        return copy_stored_value(&dst->value,
                                 source->value.source,
                                 source->value.payload,
                                 source->value.payload_size);
    }
    return 0;
}

static int copy_token_value(cs_token_value_t *dst, const cs_token_value_t *source) {
    dst->kind = source->kind;
    dst->has_value = source->has_value;
    dst->has_account = source->has_account;
    dst->account_index = source->account_index;
    dst->has_fallback_account = source->has_fallback_account;
    dst->fallback_account_index = source->fallback_account_index;
    if (source->has_value) {
        return copy_stored_value(&dst->value,
                                 source->value.source,
                                 source->value.payload,
                                 source->value.payload_size);
    }
    return 0;
}

// Grow a merge-engine substructure array by one zeroed slot, returning it or NULL
// on allocation failure (the existing array is left intact).
static cs_value_flow_port_t *append_port(cs_instruction_template_t *builder) {
    cs_value_flow_port_t *grown = APP_MEM_REALLOC(builder->ports,
                                                  (builder->port_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        PRINTF("cs_instruction_template: port array growth failed\n");
        return NULL;
    }
    builder->ports = grown;
    cs_value_flow_port_t *slot = &builder->ports[builder->port_count];
    memset(slot, 0, sizeof(*slot));
    builder->port_count++;
    return slot;
}

static cs_hide_rule_t *append_hide_rule(cs_instruction_template_t *builder) {
    cs_hide_rule_t *grown = APP_MEM_REALLOC(builder->hide_rules,
                                            (builder->hide_rule_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        PRINTF("cs_instruction_template: hide rule array growth failed\n");
        return NULL;
    }
    builder->hide_rules = grown;
    cs_hide_rule_t *slot = &builder->hide_rules[builder->hide_rule_count];
    memset(slot, 0, sizeof(*slot));
    builder->hide_rule_count++;
    return slot;
}

static cs_account_reset_t *append_account_reset(cs_instruction_template_t *builder) {
    cs_account_reset_t *grown = APP_MEM_REALLOC(
        builder->account_resets,
        (builder->account_reset_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        PRINTF("cs_instruction_template: account reset array growth failed\n");
        return NULL;
    }
    builder->account_resets = grown;
    cs_account_reset_t *slot = &builder->account_resets[builder->account_reset_count];
    memset(slot, 0, sizeof(*slot));
    builder->account_reset_count++;
    return slot;
}

// NULL name is a valid unlabeled field (*out = NULL); a non-NULL name must be non-empty.
static int copy_field_name(char **out, const char *name) {
    *out = NULL;
    if (name != NULL) {
        size_t len = strlen(name);
        if (len == 0) {
            PRINTF("cs_instruction_template: empty field name rejected\n");
            return -1;
        }
        if (!APP_MEM_CALLOC((void **) out, len + 1)) {
            PRINTF("cs_instruction_template: field name allocation failed (%d bytes)\n",
                   (int) len + 1);
            return -1;
        }
        memcpy(*out, name, len);
    }
    return 0;
}

static bool ensure_table(void) {
    if (G_template_table != NULL) {
        return true;
    }
    if (!APP_MEM_CALLOC((void **) &G_template_table, sizeof(*G_template_table))) {
        PRINTF("cs_instruction_template: table allocation failed\n");
        return false;
    }
    return true;
}

cs_instruction_template_t *cs_instruction_template_open(const uint8_t target_hash[CX_SHA256_SIZE]) {
    if (!ensure_table()) {
        return NULL;
    }

    // Drop any previous unfinished builder before opening a fresh one.
    if (G_template_table->builder != NULL) {
        free_template_owned_buffers(G_template_table->builder);
        APP_MEM_FREE_AND_NULL((void **) &G_template_table->builder);
    }
    if (!APP_MEM_CALLOC((void **) &G_template_table->builder, sizeof(*G_template_table->builder))) {
        PRINTF("cs_instruction_template: builder allocation failed\n");
        return NULL;
    }
    cs_substructure_begin(target_hash);
    return G_template_table->builder;
}

cs_instruction_template_t *cs_instruction_template_current(void) {
    if (G_template_table == NULL) {
        return NULL;
    }
    return G_template_table->builder;
}

int cs_instruction_template_add_display_path(const uint8_t *path,
                                             size_t path_size,
                                             uint8_t param_type,
                                             const char *name) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_add_display_path: no builder open\n");
        return -1;
    }
    if (path_size == 0 || path_size > UINT8_MAX) {
        PRINTF("cs_instruction_template_add_display_path: invalid path size %d\n", (int) path_size);
        return -1;
    }

    uint8_t *path_copy = NULL;
    if (!APP_MEM_CALLOC((void **) &path_copy, path_size)) {
        PRINTF("cs_instruction_template_add_display_path: path allocation failed (%d bytes)\n",
               (int) path_size);
        return -1;
    }
    memcpy(path_copy, path, path_size);
    char *name_copy = NULL;
    if (copy_field_name(&name_copy, name) != 0) {
        APP_MEM_FREE_AND_NULL((void **) &path_copy);
        return -1;
    }

    cs_display_field_t *slot = append_display_field(builder);
    if (slot == NULL) {
        APP_MEM_FREE_AND_NULL((void **) &path_copy);
        APP_MEM_FREE_AND_NULL((void **) &name_copy);
        return -1;
    }
    slot->source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    slot->argument.param_type = param_type;
    slot->argument.path = path_copy;
    slot->argument.path_size = (uint8_t) path_size;
    slot->name = name_copy;
    return 0;
}

int cs_instruction_template_add_account_field(uint8_t account_index,
                                              const char *name,
                                              const uint8_t *optional_account_strategy,
                                              const cs_format_trusted_name_t *trusted_name) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_add_account_field: no builder open\n");
        return -1;
    }
    char *name_copy = NULL;
    if (copy_field_name(&name_copy, name) != 0) {
        return -1;
    }

    cs_display_field_t *slot = append_display_field(builder);
    if (slot == NULL) {
        APP_MEM_FREE_AND_NULL((void **) &name_copy);
        return -1;
    }
    slot->source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    slot->account.index = account_index;
    memcpy(&slot->account.trusted_name, trusted_name, sizeof(slot->account.trusted_name));
    if (optional_account_strategy != NULL) {
        slot->account.has_optional_account_strategy = true;
        slot->account.optional_account_strategy = *optional_account_strategy;
        PRINTF("cs_instruction_template_add_account_field: slot %d optional, strategy %d\n",
               account_index,
               *optional_account_strategy);
    }
    slot->name = name_copy;
    return 0;
}

int cs_instruction_template_add_constant_address_field(
    const uint8_t *address,
    const char *name,
    const cs_format_trusted_name_t *trusted_name) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_add_constant_address_field: no builder open\n");
        return -1;
    }
    if (address == NULL) {
        PRINTF("cs_instruction_template_add_constant_address_field: no address\n");
        return -1;
    }

    uint8_t *address_copy = NULL;
    if (!APP_MEM_CALLOC((void **) &address_copy, PUBKEY_SIZE)) {
        PRINTF("cs_instruction_template_add_constant_address_field: allocation failed\n");
        return -1;
    }
    memcpy(address_copy, address, PUBKEY_SIZE);
    char *name_copy = NULL;
    if (copy_field_name(&name_copy, name) != 0) {
        APP_MEM_FREE_AND_NULL((void **) &address_copy);
        return -1;
    }

    cs_display_field_t *slot = append_display_field(builder);
    if (slot == NULL) {
        PRINTF("cs_instruction_template_add_constant_address_field: no field slot\n");
        APP_MEM_FREE_AND_NULL((void **) &address_copy);
        APP_MEM_FREE_AND_NULL((void **) &name_copy);
        return -1;
    }
    slot->source = CS_VALUE_SOURCE_CONSTANT;
    slot->constant.address = address_copy;
    memcpy(&slot->constant.trusted_name, trusted_name, sizeof(slot->constant.trusted_name));
    slot->name = name_copy;
    PRINTF("cs_instruction_template_add_constant_address_field: address=%.*H\n",
           PUBKEY_SIZE,
           address_copy);
    return 0;
}

// Copy an optional label (NUL-terminated string) into a template-owned heap
// buffer, freeing any previous one first. An empty label leaves *dst NULL.
// Returns 0, -1 on allocation failure (leaving *dst NULL).
static int copy_optional_label(char **dst, const uint8_t *label, size_t label_size) {
    if (*dst != NULL) {
        APP_MEM_FREE_AND_NULL((void **) dst);
    }
    if (label_size > 0) {
        if (!APP_MEM_CALLOC((void **) dst, label_size + 1)) {
            PRINTF("cs_instruction_template: label allocation failed (%d bytes)\n",
                   (int) label_size + 1);
            return -1;
        }
        memcpy(*dst, label, label_size);
    }
    return 0;
}

int cs_instruction_template_set_format_amount(uint8_t decimals,
                                              const uint8_t *max_label,
                                              size_t max_label_size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL || builder->display_field_count == 0) {
        PRINTF("cs_instruction_template_set_format_amount: no field to configure\n");
        return -1;
    }
    cs_display_field_t *field = &builder->display_fields[builder->display_field_count - 1];
    if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_amount: source %d != ARGUMENT_PATH\n",
               field->source);
        return -1;
    }
    if (field->argument.param_type != CS_PARAM_TYPE_AMOUNT) {
        PRINTF("cs_instruction_template_set_format_amount: param_type %d != AMOUNT\n",
               field->argument.param_type);
        return -1;
    }
    field->argument.format.amount.decimals = decimals;
    return copy_optional_label(&field->argument.format.amount.max_label, max_label, max_label_size);
}

int cs_instruction_template_set_format_token_amount(const cs_format_token_amount_t *format,
                                                    const uint8_t *max_label,
                                                    size_t max_label_size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL || builder->display_field_count == 0) {
        PRINTF("cs_instruction_template_set_format_token_amount: no field to configure\n");
        return -1;
    }
    cs_display_field_t *field = &builder->display_fields[builder->display_field_count - 1];
    if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_token_amount: source %d != ARGUMENT_PATH\n",
               field->source);
        return -1;
    }
    if (field->argument.param_type != CS_PARAM_TYPE_TOKEN_AMOUNT) {
        PRINTF("cs_instruction_template_set_format_token_amount: param_type %d != TOKEN_AMOUNT\n",
               field->argument.param_type);
        return -1;
    }
    memcpy(&field->argument.format.token_amount, format, sizeof(*format));
    // The label and the decimals path are template-owned; never keep the caller's borrowed
    // pointers. The path shares its memory with a constant scale, so only a path is cleared.
    field->argument.format.token_amount.max_label = NULL;
    if (format->has_decimals && format->decimals.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_token_amount: decimals path size=%d\n",
               format->decimals.argument.path_size);
        field->argument.format.token_amount.decimals.argument.path = NULL;
        if (!APP_MEM_CALLOC((void **) &field->argument.format.token_amount.decimals.argument.path,
                            format->decimals.argument.path_size)) {
            PRINTF(
                "cs_instruction_template_set_format_token_amount: decimals path allocation "
                "failed\n");
            return -1;
        }
        memcpy(field->argument.format.token_amount.decimals.argument.path,
               format->decimals.argument.path,
               format->decimals.argument.path_size);
    } else {
        PRINTF("cs_instruction_template_set_format_token_amount: no decimals path\n");
    }
    if (copy_optional_label(&field->argument.format.token_amount.max_label,
                            max_label,
                            max_label_size) != 0) {
        PRINTF("cs_instruction_template_set_format_token_amount: label copy failed\n");
        return -1;
    }
    return 0;
}

int cs_instruction_template_set_format_datetime(uint32_t ticks_per_second) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL || builder->display_field_count == 0) {
        PRINTF("cs_instruction_template_set_format_datetime: no field to configure\n");
        return -1;
    }
    cs_display_field_t *field = &builder->display_fields[builder->display_field_count - 1];
    if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_datetime: source %d != ARGUMENT_PATH\n",
               field->source);
        return -1;
    }
    if (field->argument.param_type != CS_PARAM_TYPE_DATETIME) {
        PRINTF("cs_instruction_template_set_format_datetime: param_type %d != DATETIME\n",
               field->argument.param_type);
        return -1;
    }
    field->argument.format.datetime.ticks_per_second = ticks_per_second;
    return 0;
}

int cs_instruction_template_set_format_unit(const uint8_t *symbol,
                                            size_t symbol_size,
                                            uint8_t decimals,
                                            bool prefix) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL || builder->display_field_count == 0) {
        PRINTF("cs_instruction_template_set_format_unit: no field to configure\n");
        return -1;
    }
    cs_display_field_t *field = &builder->display_fields[builder->display_field_count - 1];
    if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_unit: source %d != ARGUMENT_PATH\n",
               field->source);
        return -1;
    }
    if (field->argument.param_type != CS_PARAM_TYPE_UNIT) {
        PRINTF("cs_instruction_template_set_format_unit: param_type %d != UNIT\n",
               field->argument.param_type);
        return -1;
    }
    if (field->argument.format.unit.symbol != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &field->argument.format.unit.symbol);
    }
    if (symbol_size > 0) {
        if (!APP_MEM_CALLOC((void **) &field->argument.format.unit.symbol, symbol_size + 1)) {
            PRINTF("cs_instruction_template_set_format_unit: symbol allocation failed (%d bytes)\n",
                   (int) symbol_size + 1);
            return -1;
        }
        memcpy(field->argument.format.unit.symbol, symbol, symbol_size);
    }
    field->argument.format.unit.decimals = decimals;
    field->argument.format.unit.prefix = prefix;
    return 0;
}

int cs_instruction_template_set_format_string(const cs_format_string_t *format) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL || builder->display_field_count == 0) {
        PRINTF("cs_instruction_template_set_format_string: no field to configure\n");
        return -1;
    }
    cs_display_field_t *field = &builder->display_fields[builder->display_field_count - 1];
    if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_string: source %d != ARGUMENT_PATH\n",
               field->source);
        return -1;
    }
    if (field->argument.param_type != CS_PARAM_TYPE_STRING) {
        PRINTF("cs_instruction_template_set_format_string: param_type %d != STRING\n",
               field->argument.param_type);
        return -1;
    }
    memcpy(&field->argument.format.string, format, sizeof(*format));
    return 0;
}

int cs_instruction_template_set_format_trusted_name(const cs_format_trusted_name_t *format) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL || builder->display_field_count == 0) {
        PRINTF("cs_instruction_template_set_format_trusted_name: no field to configure\n");
        return -1;
    }
    cs_display_field_t *field = &builder->display_fields[builder->display_field_count - 1];
    if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        PRINTF("cs_instruction_template_set_format_trusted_name: source %d != ARGUMENT_PATH\n",
               field->source);
        return -1;
    }
    // PARAM_ACCOUNT reads the same format slot: it also renders an address as a name.
    if (field->argument.param_type != CS_PARAM_TYPE_TRUSTED_NAME &&
        field->argument.param_type != CS_PARAM_TYPE_ACCOUNT) {
        PRINTF("cs_instruction_template_set_format_trusted_name: param_type %d takes no name\n",
               field->argument.param_type);
        return -1;
    }
    memcpy(&field->argument.format.trusted_name, format, sizeof(*format));
    return 0;
}

int cs_instruction_template_set_idl_type_pool(const uint8_t *data, size_t size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_idl_type_pool: no builder open\n");
        return -1;
    }
    if (size == 0) {
        PRINTF("cs_instruction_template_set_idl_type_pool: empty pool rejected\n");
        return -1;
    }
    // ENFORCE_UNIQUE_TAG bounds this to one call per builder; free defensively anyway.
    if (builder->idl_type_pool != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &builder->idl_type_pool);
    }
    if (!APP_MEM_CALLOC((void **) &builder->idl_type_pool, size)) {
        PRINTF("cs_instruction_template_set_idl_type_pool: allocation failed (%d bytes)\n",
               (int) size);
        return -1;
    }
    memcpy(builder->idl_type_pool, data, size);
    builder->idl_type_pool_size = size;
    return 0;
}

// Copy str_size bytes into a fresh NUL-terminated heap buffer at *dst. Empty is
// rejected; the caller skips the call when there is nothing to store.
static int set_builder_string(char **dst, const char *str, size_t str_size) {
    if (str_size == 0) {
        PRINTF("cs_instruction_template: empty string rejected\n");
        return -1;
    }
    if (*dst != NULL) {
        APP_MEM_FREE_AND_NULL((void **) dst);
    }
    if (!APP_MEM_CALLOC((void **) dst, str_size + 1)) {
        PRINTF("cs_instruction_template: string allocation failed (%d bytes)\n",
               (int) str_size + 1);
        return -1;
    }
    memcpy(*dst, str, str_size);
    return 0;
}

int cs_instruction_template_set_operation_type(const char *str, size_t str_size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_operation_type: no builder open\n");
        return -1;
    }
    return set_builder_string(&builder->operation_type, str, str_size);
}

int cs_instruction_template_set_program_name(const char *str, size_t str_size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_program_name: no builder open\n");
        return -1;
    }
    return set_builder_string(&builder->program_name, str, str_size);
}

int cs_instruction_template_set_discriminator(const uint8_t *data, size_t size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_discriminator: no builder open\n");
        return -1;
    }
    if (size > CS_DISCRIMINATOR_MAX_SIZE) {
        PRINTF("cs_instruction_template_set_discriminator: discriminator too long (%d > %d)\n",
               (int) size,
               CS_DISCRIMINATOR_MAX_SIZE);
        return -1;
    }
    if (builder->discriminator != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &builder->discriminator);
    }
    builder->discriminator_size = 0;
    if (size > 0) {
        if (!APP_MEM_CALLOC((void **) &builder->discriminator, size)) {
            PRINTF("cs_instruction_template_set_discriminator: allocation failed (%d bytes)\n",
                   (int) size);
            return -1;
        }
        memcpy(builder->discriminator, data, size);
    }
    builder->discriminator_size = (uint8_t) size;
    return 0;
}

// Record which instruction accounts carry the token account and the mint,
// so the finalize step can resolve the mint pubkey for TOKEN_AMOUNT display.
int cs_instruction_template_set_mint_assoc(uint8_t account_idx, uint8_t mint_idx) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_mint_assoc: no builder open\n");
        return -1;
    }
    builder->mint_assoc_account = account_idx;
    builder->mint_assoc_mint = mint_idx;
    builder->has_mint_assoc = true;
    return 0;
}

int cs_instruction_template_set_account_schema(const uint8_t *payload, size_t size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_account_schema: no builder open\n");
        return -1;
    }
    // ENFORCE_UNIQUE_TAG bounds this to one call per builder; release defensively anyway.
    cs_account_schema_free(&builder->account_schema);
    builder->has_account_schema = false;
    if (cs_account_schema_decode(payload, size, &builder->account_schema) != 0) {
        PRINTF("cs_instruction_template_set_account_schema: decode refused\n");
        return -1;
    }
    builder->has_account_schema = true;
    return 0;
}

int cs_instruction_template_add_port(const cs_value_flow_port_t *port) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_add_port: no builder open\n");
        return -1;
    }
    cs_value_flow_port_t *slot = append_port(builder);
    if (slot == NULL) {
        return -1;
    }
    slot->direction = port->direction;
    slot->value_kind = port->value_kind;
    slot->has_optional_account_strategy = port->has_optional_account_strategy;
    slot->optional_account_strategy = port->optional_account_strategy;
    slot->has_token = port->has_token;

    if (port->candidate_count > 0) {
        if (!APP_MEM_CALLOC((void **) &slot->account_candidates, port->candidate_count)) {
            PRINTF("cs_instruction_template_add_port: candidate list allocation failed\n");
            free_port_owned_buffers(slot);
            return -1;
        }
        memcpy(slot->account_candidates, port->account_candidates, port->candidate_count);
        slot->candidate_count = port->candidate_count;
    }
    if (copy_amount_value(&slot->amount, &port->amount) != 0) {
        free_port_owned_buffers(slot);
        return -1;
    }
    if (port->has_token) {
        if (copy_token_value(&slot->token, &port->token) != 0) {
            free_port_owned_buffers(slot);
            return -1;
        }
    }
    if (port->active_when_size > 0) {
        if (!APP_MEM_CALLOC((void **) &slot->active_when, port->active_when_size)) {
            PRINTF("cs_instruction_template_add_port: active_when allocation failed\n");
            free_port_owned_buffers(slot);
            return -1;
        }
        memcpy(slot->active_when, port->active_when, port->active_when_size);
        slot->active_when_size = port->active_when_size;
    }
    return 0;
}

int cs_instruction_template_add_hide_rule(const cs_hide_rule_t *rule) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_add_hide_rule: no builder open\n");
        return -1;
    }
    cs_hide_rule_t *slot = append_hide_rule(builder);
    if (slot == NULL) {
        return -1;
    }
    slot->rule_set_index = rule->rule_set_index;
    slot->condition = rule->condition;
    if (copy_stored_value(&slot->target,
                          rule->target.source,
                          rule->target.payload,
                          rule->target.payload_size) != 0) {
        free_hide_rule_owned_buffers(slot);
        return -1;
    }
    return 0;
}

int cs_instruction_template_add_account_reset(const cs_account_reset_t *reset) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_add_account_reset: no builder open\n");
        return -1;
    }
    cs_account_reset_t *slot = append_account_reset(builder);
    if (slot == NULL) {
        return -1;
    }
    slot->account_index = reset->account_index;
    slot->value_kind = reset->value_kind;
    slot->require_pre_balance_zero = reset->require_pre_balance_zero;
    slot->require_native_pre_balance_zero = reset->require_native_pre_balance_zero;
    slot->has_reset_value = reset->has_reset_value;
    slot->has_token = reset->has_token;
    slot->has_scope = reset->has_scope;

    if (reset->has_reset_value) {
        if (copy_amount_value(&slot->reset_value, &reset->reset_value) != 0) {
            free_account_reset_owned_buffers(slot);
            return -1;
        }
    }
    if (reset->has_token) {
        if (copy_token_value(&slot->token, &reset->token) != 0) {
            free_account_reset_owned_buffers(slot);
            return -1;
        }
    }
    if (reset->has_scope) {
        slot->scope.has_program_id = reset->scope.has_program_id;
        slot->scope.has_witness = reset->scope.has_witness;
        slot->scope.witness_reset_index = reset->scope.witness_reset_index;
        PRINTF("cs_instruction_template_add_account_reset: scope has_witness=%d\n",
               reset->scope.has_witness);
        if (reset->scope.has_program_id) {
            memcpy(slot->scope.scope_program_id, reset->scope.scope_program_id, PUBKEY_SIZE);
        }
        if (reset->scope.consumer_count > 0) {
            if (!APP_MEM_CALLOC((void **) &slot->scope.consumers,
                                reset->scope.consumer_count * sizeof(*slot->scope.consumers))) {
                PRINTF("cs_instruction_template_add_account_reset: consumer array alloc failed\n");
                free_account_reset_owned_buffers(slot);
                return -1;
            }
            // Set the count before filling data so a mid-loop failure frees cleanly.
            slot->scope.consumer_count = reset->scope.consumer_count;
            for (size_t d = 0; d < reset->scope.consumer_count; d++) {
                slot->scope.consumers[d].consumer_account_index = reset->scope.consumers[d]
                                                                      .consumer_account_index;
                if (reset->scope.consumers[d].discriminator_size == 0) {
                    continue;
                }
                if (!APP_MEM_CALLOC((void **) &slot->scope.consumers[d].discriminator,
                                    reset->scope.consumers[d].discriminator_size)) {
                    PRINTF(
                        "cs_instruction_template_add_account_reset: discriminator alloc failed\n");
                    free_account_reset_owned_buffers(slot);
                    return -1;
                }
                memcpy(slot->scope.consumers[d].discriminator,
                       reset->scope.consumers[d].discriminator,
                       reset->scope.consumers[d].discriminator_size);
                slot->scope.consumers[d].discriminator_size = reset->scope.consumers[d]
                                                                  .discriminator_size;
            }
        }
    }
    return 0;
}

int cs_instruction_template_set_owner_assoc(uint8_t account_idx,
                                            uint8_t owner_source,
                                            const uint8_t *owner_payload,
                                            size_t owner_payload_size) {
    cs_instruction_template_t *builder = cs_instruction_template_current();
    if (builder == NULL) {
        PRINTF("cs_instruction_template_set_owner_assoc: no builder open\n");
        return -1;
    }
    if (copy_stored_value(&builder->owner_assoc_owner,
                          owner_source,
                          owner_payload,
                          owner_payload_size) != 0) {
        return -1;
    }
    builder->owner_assoc_account = account_idx;
    builder->has_owner_assoc = true;
    return 0;
}

int cs_instruction_template_commit(void) {
    if (G_template_table == NULL || G_template_table->builder == NULL) {
        PRINTF("cs_instruction_template_commit: no builder open\n");
        return -1;
    }

    // An empty OPERATION_TYPE means the merge engine removes this instruction before it
    // draws anything and before it applies the hide rules. Only an ACCOUNT_RESET still has
    // an effect after the removal, because the safe-account set is built before it.
    if (G_template_table->builder->operation_type == NULL) {
        // A port declares that the instruction moves value. A removed instruction shows no
        // value movement to the user.
        if (G_template_table->builder->port_count > 0) {
            PRINTF("cs_instruction_template_commit: %d ports declared under no OPERATION_TYPE\n",
                   (int) G_template_table->builder->port_count);
            return -1;
        }
        // A removed instruction gets no screen. A display field has no screen to write to
        // and a hide rule has no screen to remove.
        if (G_template_table->builder->display_field_count > 0 ||
            G_template_table->builder->hide_rule_count > 0) {
            PRINTF(
                "cs_instruction_template_commit: %d fields and %d hide rules under no "
                "OPERATION_TYPE\n",
                (int) G_template_table->builder->display_field_count,
                (int) G_template_table->builder->hide_rule_count);
            return -1;
        }
    }

    // Grow the pointer array by one, then hand the builder block over: a zero-copy
    // transfer, so the builder's idl_type_pool rides along with no aliasing.
    cs_instruction_template_t **grown = APP_MEM_REALLOC(
        G_template_table->committed,
        (G_template_table->committed_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        PRINTF("cs_instruction_template_commit: committed array growth failed\n");
        return -1;
    }
    G_template_table->committed = grown;

    G_template_table->committed[G_template_table->committed_count] = G_template_table->builder;
    G_template_table->committed_count++;
    G_template_table->builder = NULL;
    return 0;
}

size_t cs_instruction_template_committed_count(void) {
    if (G_template_table == NULL) {
        return 0;
    }
    return G_template_table->committed_count;
}

bool cs_instruction_template_pending(void) {
    if (G_template_table == NULL) {
        return false;
    }
    return G_template_table->builder != NULL;
}

bool cs_instruction_template_is_hidden(const cs_instruction_template_t *template) {
    if (template == NULL) {
        PRINTF("cs_instruction_template_is_hidden: no template\n");
        return false;
    }
    PRINTF("cs_instruction_template_is_hidden: %d\n", template->operation_type == NULL);
    return template->operation_type == NULL;
}

const cs_instruction_template_t *cs_instruction_template_find(const uint8_t program_id[PUBKEY_SIZE],
                                                              const uint8_t *data,
                                                              size_t data_size) {
    if (G_template_table == NULL) {
        PRINTF("cs_instruction_template_find: no template table\n");
        return NULL;
    }

    // A catch-all template matches alongside the specific ones, so keep the longest match to
    // stay independent of the streaming order.
    const cs_instruction_template_t *best = NULL;
    for (size_t i = 0; i < G_template_table->committed_count; i++) {
        const cs_instruction_template_t *template = G_template_table->committed[i];
        if (memcmp(template->program_id, program_id, PUBKEY_SIZE) != 0) {
            continue;
        }
        if (data_size < template->discriminator_size) {
            continue;
        }
        // Empty discriminator matches any instruction (and keeps NULL out of memcmp).
        if (template->discriminator_size > 0 &&
            memcmp(data, template->discriminator, template->discriminator_size) != 0) {
            continue;
        }
        if (best == NULL || template->discriminator_size > best->discriminator_size) {
            PRINTF("cs_instruction_template_find: template %d matches, discriminator_size=%d\n",
                   (int) i,
                   template->discriminator_size);
            best = template;
        }
    }
    if (best == NULL) {
        PRINTF("cs_instruction_template_find: no template matches the instruction\n");
    }
    return best;
}

void cs_instruction_template_table_reset(void) {
    cs_substructure_reset();
    if (G_template_table != NULL) {
        if (G_template_table->builder != NULL) {
            free_template_owned_buffers(G_template_table->builder);
            APP_MEM_FREE_AND_NULL((void **) &G_template_table->builder);
        }
        // Each committed template owns heap buffers and its own block; free the
        // buffers then the block per entry, then the pointer array, before the table.
        for (size_t i = 0; i < G_template_table->committed_count; i++) {
            free_template_owned_buffers(G_template_table->committed[i]);
            APP_MEM_FREE_AND_NULL((void **) &G_template_table->committed[i]);
        }
        if (G_template_table->committed != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &G_template_table->committed);
        }
        APP_MEM_FREE_AND_NULL((void **) &G_template_table);
    }
}
