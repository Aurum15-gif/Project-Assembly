/*
 * Memory of the computer that the card uses too. The card reaches it at its real
 * addresses, and all of it stays in the driver's page tables while it exists.
 */
#include "system.h"

struct shared {
    /* Where the driver sees it, or NULL if it is a program's own memory. */
    char *start;
    unsigned long pages;
    /* The real address of each page of a program. */
    unsigned long *addresses;
    enum caching caching;
    /* The core, and each open file that it can be mapped with. */
    unsigned long users;
};

static enum caching caching_of(NvU32 kind)
{
    switch (kind) {
    case NV_MEMORY_CACHED:
        return CACHED;
    case NV_MEMORY_WRITECOMBINED:
        return WRITE_COMBINING;
    default:
        return UNCACHED;
    }
}

void use_shared(struct shared *shared)
{
    shared->users++;
}

void leave_shared(struct shared *shared)
{
    if (--shared->users == 0) {
        if (shared->addresses) {
            kernel->leave_pages(shared->addresses, shared->pages);
            return_memory(shared->addresses);
        } else {
            kernel->return_pages(shared->start, shared->pages);
        }
        return_memory(shared);
    }
}

unsigned long shared_pages(const struct shared *shared)
{
    return shared->pages;
}

unsigned long address_of(const struct shared *shared, unsigned long page)
{
    return shared->addresses ? shared->addresses[page] : kernel->find_physical(shared->start + page * PAGE);
}

enum caching shared_caching(const struct shared *shared)
{
    return shared->caching;
}

/* The kernel always clears it. */
NV_STATUS NV_API_CALL nv_alloc_pages(nv_state_t *nv, NvU32 count, NvU64 size, NvBool in_a_row, NvU32 kind, NvBool zeroed,
                                     NvBool unencrypted, NvS32 node, NvU64 *addresses, void **memory)
{
    struct shared *shared;

    if (count == 0 || (!in_a_row && size < PAGE))
        return NV_ERR_INVALID_ARGUMENT;
    shared = take_memory(sizeof(*shared));
    if (!shared)
        return NV_ERR_NO_MEMORY;
    shared->start = kernel->take_card_pages(count, in_a_row ? count : size / PAGE, caching_of(kind));
    if (!shared->start) {
        return_memory(shared);
        return NV_ERR_NO_MEMORY;
    }
    shared->caching = caching_of(kind);
    shared->pages = count;
    shared->addresses = NULL;
    shared->users = 1;
    for (NvU32 page = 0; page < (in_a_row ? 1 : count); page++)
        addresses[page] = address_of(shared, page);
    *memory = shared;
    return NV_OK;
}

NV_STATUS NV_API_CALL nv_free_pages(nv_state_t *nv, NvU32 count, NvBool in_a_row, NvU32 kind, void *memory)
{
    leave_shared(memory);
    return NV_OK;
}

void *NV_API_CALL nv_alloc_kernel_mapping(nv_state_t *nv, void *memory, NvU64 page, NvU32 offset, NvU64 bytes, void **mapping)
{
    struct shared *shared = memory;

    *mapping = NULL;
    if (!shared->start || page >= shared->pages || bytes > (shared->pages - page) * PAGE - offset)
        return NULL;
    return shared->start + page * PAGE + offset;
}

void NV_API_CALL nv_free_kernel_mapping(nv_state_t *nv, void *memory, void *address, void *mapping) { }

/* Let the card use a program's own memory, which stays where it is until os_unlock_user_pages. */
NV_STATUS NV_API_CALL os_lock_user_pages(void *start, NvU64 count, void **memory, NvU32 flags)
{
    struct shared *shared;
    long result;

    if (count == 0 || count > NV_U64_MAX / PAGE)
        return NV_ERR_INVALID_ADDRESS;
    shared = take_memory(sizeof(*shared));
    if (!shared)
        return NV_ERR_NO_MEMORY;
    shared->start = NULL;
    shared->pages = count;
    shared->caching = CACHED;
    shared->users = 1;
    shared->addresses = take_memory(count * sizeof(*shared->addresses));
    if (!shared->addresses) {
        return_memory(shared);
        return NV_ERR_NO_MEMORY;
    }
    result = kernel->keep_pages((unsigned long)start, count, FLD_TEST_DRF(_LOCK_USER_PAGES, _FLAGS, _WRITE, _YES, flags),
                                shared->addresses);
    if (result != 0) {
        return_memory(shared->addresses);
        return_memory(shared);
        return result == -14 /* EFAULT */ ? NV_ERR_INVALID_ADDRESS : NV_ERR_NO_MEMORY;
    }
    *memory = shared;
    return NV_OK;
}

NV_STATUS NV_API_CALL os_unlock_user_pages(NvU64 count, void *memory, NvU32 flags)
{
    leave_shared(memory);
    return NV_OK;
}

NV_STATUS NV_API_CALL nv_register_user_pages(nv_state_t *nv, NvU64 count, NvU64 *addresses, void *import, void **memory,
                                             NvBool unencrypted)
{
    struct shared *shared = *memory;

    if (count > shared->pages)
        return NV_ERR_INVALID_ARGUMENT;
    for (NvU64 page = 0; page < count; page++)
        addresses[page] = address_of(shared, page);
    return NV_OK;
}

void NV_API_CALL nv_unregister_user_pages(nv_state_t *nv, NvU64 count, void **import, void **memory) { }

/* No program has registers of another device that the card could use. */
NV_STATUS NV_API_CALL os_lookup_user_io_memory(void *start, NvU64 count, NvU64 **addresses)
{
    return NV_ERR_INVALID_ADDRESS;
}

/* Nothing translates addresses between the card and memory, and x86 keeps both alike. */

NV_STATUS NV_API_CALL nv_dma_map_alloc(nv_dma_device_t *device, NvU64 count, NvU64 *addresses, NvBool in_a_row,
                                       NvBool only_read, void **memory)
{
    return NV_OK;
}

NV_STATUS NV_API_CALL nv_dma_unmap_alloc(nv_dma_device_t *device, NvU64 count, NvU64 *addresses, void **memory)
{
    return NV_OK;
}

NV_STATUS NV_API_CALL nv_dma_map_mmio(nv_dma_device_t *device, NvU64 count, NvU64 *address)
{
    return NV_OK;
}

void NV_API_CALL nv_dma_unmap_mmio(nv_dma_device_t *device, NvU64 count, NvU64 address) { }
void NV_API_CALL nv_dma_cache_invalidate(nv_dma_device_t *device, void *memory) { }
