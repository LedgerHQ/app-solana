// Argument-path checker. See idl_path.h for the contract.

#include "idl_path.h"
#include "idl_kinds.h"
#include "idl_pool.h"
#include "os_print.h"

// Read one big-endian step of `width` bytes at `offset`. Returns 0, -1 when the packed path
// is too short to hold it.
static int read_step(const uint8_t *path, size_t path_size, size_t offset, size_t width,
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

// Follow one step through an array entry. Returns the element type's pool index, or -1 when
// the step addresses elements the descriptor cannot vouch for.
static int array_step(const idl_pool_entry_t *entry, uint32_t step, bool iteration_allowed,
                      uint8_t *out_ref) {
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
    if (entry->ref_count < 1) {
        PRINTF("idl_path: array entry declares no element type\n");
        return -1;
    }
    *out_ref = entry->refs[0];
    return 0;
}

// Follow one step through a non-array container. Returns the child's pool index, or -1 when
// the container has no such child.
static int container_step(const idl_pool_entry_t *entry, uint32_t step, uint8_t *out_ref) {
    if (entry->kind == IDL_KIND_OPTION_DYNAMIC || entry->kind == IDL_KIND_OPTION_FIXED ||
        entry->kind == IDL_KIND_OPTION_ZEROABLE || entry->kind == IDL_KIND_OPTION_REMAINDER) {
        // An option wraps one type, and the step table gives 0 as the only value for it.
        if (step != 0) {
            PRINTF("idl_path: option step %d, only 0 names the inner type\n", (int) step);
            return -1;
        }
        if (entry->ref_count < 1) {
            PRINTF("idl_path: option entry declares no inner type\n");
            return -1;
        }
        *out_ref = entry->refs[0];
        return 0;
    }
    if (step >= entry->ref_count) {
        PRINTF("idl_path: step %d out of range of the %d declared children\n",
               (int) step,
               entry->ref_count);
        return -1;
    }
    if (entry->kind == IDL_KIND_HIDDEN_PREFIX || entry->kind == IDL_KIND_HIDDEN_SUFFIX) {
        // A wrapper stores [skip, inner] while the step table names the visible inner 0.
        *out_ref = entry->refs[1 - step];
    } else {
        *out_ref = entry->refs[step];
    }
    return 0;
}

int idl_path_check(const uint8_t *path, size_t path_size, bool iteration_allowed) {
    PRINTF("idl_path_check: path=%.*H iteration_allowed=%d\n",
           (int) path_size,
           path,
           (int) iteration_allowed);
    if (path == NULL || path_size == 0) {
        PRINTF("idl_path_check: empty path\n");
        return -1;
    }
    if (!idl_pool_ready()) {
        PRINTF("idl_path_check: no pool loaded\n");
        return -1;
    }
    const idl_pool_entry_t *entry = idl_pool_entry(idl_pool_root_index());
    if (entry == NULL) {
        PRINTF("idl_path_check: root entry out of range\n");
        return -1;
    }

    uint8_t step_count = path[0];
    size_t offset = 1;
    bool descent_complete = true;
    for (size_t i = 0; i < step_count; i++) {
        size_t width = idl_kind_step_width(entry->kind, entry->disc_kind);
        if (width == 0) {
            PRINTF("idl_path_check: step %d descends into kind %d, which has no children\n",
                   (int) i,
                   entry->kind);
            return -1;
        }
        uint32_t step = 0;
        if (read_step(path, path_size, offset, width, &step) != 0) {
            return -1;
        }
        offset += width;

        if (entry->kind == IDL_KIND_ENUM) {
            // A variant payload is a self-contained descriptor the wallet ships per
            // transaction, so the pool alone says nothing about the steps below this one.
            // The walk checks that tail as it descends it.
            if (step >= entry->total_variants) {
                PRINTF("idl_path_check: variant index %d out of range of %d variants\n",
                       (int) step,
                       entry->total_variants);
                return -1;
            }
            PRINTF("idl_path_check: step %d enters variant %d, tail left to the walk\n",
                   (int) i,
                   (int) step);
            descent_complete = false;
            break;
        }

        uint8_t ref = 0;
        if (idl_kind_is_array(entry->kind)) {
            if (array_step(entry, step, iteration_allowed, &ref) != 0) {
                return -1;
            }
        } else if (container_step(entry, step, &ref) != 0) {
            return -1;
        }
        entry = idl_pool_entry(ref);
        if (entry == NULL) {
            PRINTF("idl_path_check: step %d resolves to no pool entry\n", (int) i);
            return -1;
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
    } else if (!idl_kind_emits_value(entry->kind)) {
        // The walk would emit nothing for it and the slot would stay empty, which is a
        // field the descriptor asked for and the device can only drop.
        PRINTF("idl_path_check: path ends on container kind %d\n", entry->kind);
        status = -1;
    } else {
        PRINTF("idl_path_check: path names a value of kind %d\n", entry->kind);
    }
    return status;
}
