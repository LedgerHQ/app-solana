// Argument-path checker. See idl_path.h for the contract.

#include <string.h>

#include "idl_path.h"
#include "idl_inline.h"
#include "idl_kinds.h"
#include "idl_pool.h"
#include "cs_enum_cache.h"
#include "os_print.h"

// The node the descent stands on. A pool entry and an inline node carry the same
// metadata, so the checks read `entry` alone. `children` and `end` locate the
// embedded children an inline node owns instead of the pool refs.
typedef struct path_node_s {
    idl_pool_entry_t entry;
    bool is_inline;
    const uint8_t *children;
    const uint8_t *end;
} path_node_t;

// Read one big-endian step of `width` bytes at `offset`. Returns 0, -1 when the packed path
// is too short to hold it.
static int read_step(const uint8_t *path,
                     size_t path_size,
                     size_t offset,
                     size_t width,
                     uint32_t *out_value) {
    if (offset + width > path_size) {
        PRINTF("idl_path: packed step at offset %d runs past the %d byte path\n",
               (int) offset,
               (int) path_size);
        return -1;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < width; i++) {
        value = (value << 8) | path[offset + i];
    }
    *out_value = value;
    return 0;
}

// Check one step through an array node. Returns 0, -1 when the step addresses elements the
// descriptor cannot vouch for.
static int check_array_step(const idl_pool_entry_t *entry, uint32_t step, bool iteration_allowed) {
    if (step == IDL_PATH_ITERATE_ALL) {
        if (!iteration_allowed) {
            PRINTF("idl_path: iterate-all step where the use site takes exactly one value\n");
            return -1;
        }
        // The count is the descriptor's own here, so a zero-length one yields nothing for
        // every possible instruction data: a dead path, not an absence to discover.
        if (entry->kind == IDL_KIND_ARRAY_FIXED && entry->fixed_size == 0) {
            PRINTF("idl_path: iterate-all over an ARRAY_FIXED of declared count 0\n");
            return -1;
        }
    } else if (idl_kind_is_host_counted_array(entry->kind)) {
        PRINTF("idl_path: literal element index %d under a host-counted array\n", (int) step);
        return -1;
    } else if (step >= entry->fixed_size) {
        PRINTF("idl_path: element index %d out of range of the declared count %d\n",
               (int) step,
               entry->fixed_size);
        return -1;
    }
    return 0;
}

// Report which child of `entry` the step value `step` names, as a position among the
// children the node declares. Returns 0, -1 when the node has no such child.
static int step_to_child(const idl_pool_entry_t *entry,
                         uint32_t step,
                         bool iteration_allowed,
                         size_t *out_child) {
    if (idl_kind_is_array(entry->kind)) {
        if (check_array_step(entry, step, iteration_allowed) != 0) {
            return -1;
        }
        // Every element shares the one element type the array declares.
        *out_child = 0;
    } else if (entry->kind == IDL_KIND_OPTION_DYNAMIC || entry->kind == IDL_KIND_OPTION_FIXED ||
               entry->kind == IDL_KIND_OPTION_ZEROABLE ||
               entry->kind == IDL_KIND_OPTION_REMAINDER) {
        // An option wraps one type, and the step table gives 0 as the only value for it.
        if (step != 0) {
            PRINTF("idl_path: option step %d, only 0 names the inner type\n", (int) step);
            return -1;
        }
        *out_child = 0;
    } else if (entry->kind == IDL_KIND_HIDDEN_PREFIX || entry->kind == IDL_KIND_HIDDEN_SUFFIX) {
        // A wrapper declares [skip, inner] while the step table names the visible inner 0.
        if (step > 1) {
            PRINTF("idl_path: hidden wrapper step %d, only 0 and 1 name a side\n", (int) step);
            return -1;
        }
        *out_child = 1 - step;
    } else {
        if (step >= entry->ref_count) {
            PRINTF("idl_path: step %d out of range of the %d declared children\n",
                   (int) step,
                   entry->ref_count);
            return -1;
        }
        *out_child = step;
    }
    if (*out_child >= entry->ref_count) {
        PRINTF("idl_path: node of kind %d declares no child %d\n", entry->kind, (int) *out_child);
        return -1;
    }
    return 0;
}

// Move `node` down to its `child` position. Returns 0, -1 when the descriptor holds no
// such child.
static int enter_child(idl_inline_scratch_t *scratch, path_node_t *node, size_t child) {
    if (node->is_inline) {
        const uint8_t *child_ptr;
        if (idl_inline_child(scratch, node->children, node->end, child, &child_ptr) != 0) {
            PRINTF("idl_path: inline child %d not reachable\n", (int) child);
            return -1;
        }
        size_t header_len;
        if (idl_inline_parse(scratch, child_ptr, node->end, &node->entry, &header_len) != 0) {
            PRINTF("idl_path: inline child %d header refused\n", (int) child);
            return -1;
        }
        node->children = child_ptr + header_len;
    } else {
        const idl_pool_entry_t *entry = idl_pool_entry(node->entry.refs[child]);
        if (entry == NULL) {
            PRINTF("idl_path: pool child %d resolves to no entry\n", (int) child);
            return -1;
        }
        memcpy(&node->entry, entry, sizeof(node->entry));
    }
    return 0;
}

// Move `node` down into the variant `step` of the enum it stands on. Returns 0 with
// *descended false when the cache holds no descriptor for that variant, or -1 when no
// field can exist under it.
static int enter_variant(idl_inline_scratch_t *scratch,
                         path_node_t *node,
                         const uint8_t program_id[PUBKEY_SIZE],
                         uint32_t step,
                         bool *descended) {
    *descended = false;
    if (step >= node->entry.total_variants) {
        PRINTF("idl_path: variant index %d out of range of %d variants\n",
               (int) step,
               node->entry.total_variants);
        return -1;
    }
    const cs_enum_variant_t *variant = cs_enum_cache_find(program_id,
                                                          node->entry.enum_id,
                                                          node->entry.enum_id_len,
                                                          (uint16_t) step);
    if (variant == NULL) {
        PRINTF("idl_path: no descriptor for variant %d, tail left to the walk\n", (int) step);
        return 0;
    }
    if (variant->payload_kind != CS_VARIANT_PAYLOAD_INLINE) {
        PRINTF("idl_path: variant %d carries payload kind 0x%02x, which names no field\n",
               (int) step,
               variant->payload_kind);
        return -1;
    }
    node->is_inline = true;
    node->end = variant->payload.inline_descriptor.bytes + variant->payload.inline_descriptor.size;
    size_t header_len;
    if (idl_inline_parse(scratch,
                         variant->payload.inline_descriptor.bytes,
                         node->end,
                         &node->entry,
                         &header_len) != 0) {
        PRINTF("idl_path: variant %d inline descriptor refused\n", (int) step);
        return -1;
    }
    node->children = variant->payload.inline_descriptor.bytes + header_len;
    PRINTF("idl_path: descending into the payload of variant %d, kind %d\n",
           (int) step,
           node->entry.kind);
    *descended = true;
    return 0;
}

// Walk the steps of `path` down the descriptor. Returns 0 when the path could name a
// value, -1 otherwise.
static int check_path_inner(idl_inline_scratch_t *scratch,
                            const uint8_t program_id[PUBKEY_SIZE],
                            const uint8_t *path,
                            size_t path_size,
                            bool iteration_allowed) {
    const idl_pool_entry_t *root = idl_pool_entry(idl_pool_root_index());
    if (root == NULL) {
        PRINTF("idl_path_check: root entry out of range\n");
        return -1;
    }
    path_node_t node = {0};
    memcpy(&node.entry, root, sizeof(node.entry));

    uint8_t step_count = path[0];
    size_t offset = 1;
    bool descent_complete = true;
    for (size_t i = 0; i < step_count; i++) {
        size_t width = idl_kind_step_width(node.entry.kind, node.entry.disc_kind);
        if (width == 0) {
            PRINTF("idl_path_check: step %d descends into kind %d, which has no children\n",
                   (int) i,
                   node.entry.kind);
            return -1;
        }
        uint32_t step = 0;
        if (read_step(path, path_size, offset, width, &step) != 0) {
            return -1;
        }
        offset += width;

        if (node.entry.kind == IDL_KIND_ENUM) {
            bool descended = false;
            if (enter_variant(scratch, &node, program_id, step, &descended) != 0) {
                return -1;
            }
            if (!descended) {
                // The wallet ships a variant descriptor only for the variants a
                // transaction selects, so the pool alone says nothing below this step.
                descent_complete = false;
                break;
            }
        } else {
            size_t child = 0;
            if (step_to_child(&node.entry, step, iteration_allowed, &child) != 0) {
                PRINTF("idl_path_check: step %d refused\n", (int) i);
                return -1;
            }
            if (enter_child(scratch, &node, child) != 0) {
                PRINTF("idl_path_check: step %d resolves to no descriptor node\n", (int) i);
                return -1;
            }
        }
    }

    int status = 0;
    if (!descent_complete) {
        PRINTF("idl_path_check: accepted down to an enum variant\n");
    } else if (offset != path_size) {
        PRINTF("idl_path_check: %d trailing byte(s) after %d step(s)\n",
               (int) (path_size - offset),
               step_count);
        status = -1;
    } else if (!idl_kind_emits_value(node.entry.kind)) {
        // The walk would emit nothing for it and the slot would stay empty, which is a
        // field the descriptor asked for and the device can only drop.
        PRINTF("idl_path_check: path ends on container kind %d\n", node.entry.kind);
        status = -1;
    } else {
        PRINTF("idl_path_check: path names a value of kind %d\n", node.entry.kind);
    }
    return status;
}

int idl_path_check(const uint8_t program_id[PUBKEY_SIZE],
                   const uint8_t *path,
                   size_t path_size,
                   bool iteration_allowed) {
    PRINTF("idl_path_check: path=%.*H iteration_allowed=%d\n",
           (int) path_size,
           path,
           (int) iteration_allowed);
    if (path == NULL || path_size == 0) {
        PRINTF("idl_path_check: empty path\n");
        return -1;
    }
    if (program_id == NULL) {
        PRINTF("idl_path_check: no program id to key the variant cache with\n");
        return -1;
    }
    if (!idl_pool_ready()) {
        PRINTF("idl_path_check: no pool loaded\n");
        return -1;
    }
    idl_inline_scratch_t scratch = {0};
    int status = check_path_inner(&scratch, program_id, path, path_size, iteration_allowed);
    idl_inline_scratch_release(&scratch);
    return status;
}
