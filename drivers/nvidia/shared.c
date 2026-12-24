/*
 * Memory of the computer that the card uses too. The card reaches it at its real
 * addresses, and all of it stays in the driver's page tables while it exists.
 */
#include "system.h"

#define PAGE 4096ul

struct shared {
    char *start;
    unsigned long pages;
    /* The core, and each program that has it in its memory. */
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
    shared->pages = count;
    shared->users = 1;
    for (NvU32 page = 0; page < (in_a_row ? 1 : count); page++)
        addresses[page] = kernel->find_physical(shared->start + page * PAGE);
    *memory = shared;
    return NV_OK;
}

NV_STATUS NV_API_CALL nv_free_pages(nv_state_t *nv, NvU32 count, NvBool in_a_row, NvU32 kind, void *memory)
{
    struct shared *shared = memory;

    if (--shared->users == 0) {
        kernel->return_pages(shared->start, shared->pages);
        return_memory(shared);
    }
    return NV_OK;
}

void *NV_API_CALL nv_alloc_kernel_mapping(nv_state_t *nv, void *memory, NvU64 page, NvU32 offset, NvU64 bytes, void **mapping)
{
    struct shared *shared = memory;

    *mapping = NULL;
    if (page >= shared->pages || bytes > (shared->pages - page) * PAGE - offset)
        return NULL;
    return shared->start + page * PAGE + offset;
}

void NV_API_CALL nv_free_kernel_mapping(nv_state_t *nv, void *memory, void *address, void *mapping) { }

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
