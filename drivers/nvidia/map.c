/*
 * Memory that a program maps. The core first says for an open file what may be mapped, and
 * then the program calls mmap with that file, as nv-mmap.c does on Linux.
 */
#include "system.h"

#define ENXIO 6
#define EINVAL 22
#define ERANGE 34

struct window {
    /* Memory of the computer, from this page on, or 0. */
    struct shared *memory;
    unsigned long page;
    /* Else parts of the card's registers or memory. */
    unsigned long count;
    NvU32 caching;
    NvBool may_write;
    MemoryRange ranges[];
};

struct window *new_window(const nv_usermap_access_params_t *access, NvU32 protection, void *memory, NvU64 page)
{
    unsigned long count = memory ? 0 : access->memArea.numRanges;
    struct window *window = take_memory(sizeof(*window) + count * sizeof(MemoryRange));

    if (!window)
        return NULL;
    window->memory = memory;
    window->page = page;
    window->count = count;
    window->caching = access->caching;
    window->may_write = (protection & NV_PROTECT_WRITEABLE) != 0;
    if (memory)
        use_shared(memory);
    else
        memcpy(window->ranges, access->memArea.pRanges, count * sizeof(MemoryRange));
    return window;
}

void drop_window(struct window *window)
{
    if (!window)
        return;
    if (window->memory)
        leave_shared(window->memory);
    return_memory(window);
}

static int lies_in(const nv_aperture_t *whole, const MemoryRange *part)
{
    return whole && part->start - whole->cpu_address < whole->size;
}

/* Registers act on each access. Writes to the card's memory may wait for each other. */
static enum caching caching_of_card(const struct window *window)
{
    const nv_state_t *card = the_card();
    const MemoryRange *first = window->ranges;

    if (lies_in(card->regs, first) || lies_in(&card->ud, first))
        return UNCACHED;
    if (window->caching == NV_MEMORY_DEFAULT || window->caching == NV_MEMORY_WRITECOMBINED)
        return WRITE_COMBINING;
    return UNCACHED;
}

/* Add bytes to the answer, whose last part may go on. Returns 0 if it is full. */
static int add(struct mapping *answer, unsigned long start, unsigned long bytes)
{
    struct part *last = answer->parts + answer->count;

    if (answer->count && last[-1].start + last[-1].bytes == start) {
        last[-1].bytes += bytes;
        return 1;
    }
    if (answer->count == MOST_PARTS)
        return 0;
    last->start = start;
    last->bytes = bytes;
    answer->count++;
    return 1;
}

static long find_shared(const struct window *window, struct mapping *answer)
{
    unsigned long page = window->page + answer->offset / PAGE, end = window->page + answer->bytes / PAGE;

    if (window->page > shared_pages(window->memory) || answer->bytes / PAGE > shared_pages(window->memory) - window->page)
        return -ERANGE;
    answer->caching = shared_caching(window->memory);
    while (page < end && add(answer, address_of(window->memory, page), PAGE))
        page++;
    return 0;
}

static long find_in_card(const struct window *window, struct mapping *answer)
{
    unsigned long place = 0;

    for (unsigned long number = 0; number < window->count; number++) {
        if ((window->ranges[number].start | window->ranges[number].size) % PAGE)
            return -EINVAL;
        place += window->ranges[number].size;
    }
    if (place != answer->bytes)
        return -ENXIO;
    answer->is_device = 1;
    answer->caching = caching_of_card(window);
    place = 0;
    for (unsigned long number = 0; number < window->count; number++) {
        const MemoryRange *range = window->ranges + number;
        unsigned long skipped = answer->offset > place ? answer->offset - place : 0;

        if (skipped < range->size && !add(answer, range->start + skipped, range->size - skipped))
            break;
        place += range->size;
    }
    return 0;
}

long find_mapping(const struct window *window, struct mapping *answer)
{
    if (!window)
        return -EINVAL;
    answer->count = answer->is_device = 0;
    answer->may_write = window->may_write;
    return window->memory ? find_shared(window, answer) : find_in_card(window, answer);
}

/* The core's name for the pages of a program's mapping is their real address. */

NV_STATUS NV_API_CALL nv_alloc_user_mapping(nv_state_t *nv, void *memory, NvU64 page, NvU32 offset, NvU64 bytes,
                                            NvU32 protection, NvU64 *address, void **mapping)
{
    if (page >= shared_pages(memory))
        return NV_ERR_INVALID_ARGUMENT;
    *address = address_of(memory, page) + offset;
    return NV_OK;
}

void NV_API_CALL nv_free_user_mapping(nv_state_t *nv, void *memory, NvU64 address, void *mapping) { }

NV_STATUS NV_API_CALL os_match_mmap_offset(void *memory, NvU64 address, NvU64 *page)
{
    /* Most memory has all its pages in a row. */
    unsigned long guess = (address - address_of(memory, 0)) / PAGE;

    if (guess < shared_pages(memory) && address_of(memory, guess) == address) {
        *page = guess;
        return NV_OK;
    }
    for (guess = 0; guess < shared_pages(memory); guess++) {
        if (address_of(memory, guess) == address) {
            *page = guess;
            return NV_OK;
        }
    }
    return NV_ERR_OBJECT_NOT_FOUND;
}
