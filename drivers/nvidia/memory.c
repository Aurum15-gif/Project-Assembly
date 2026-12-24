/*
 * Memory for the driver's own records. Pieces up to 2 KiB have a power of two as their
 * size and come from pages that are never given back; larger ones have pages of their own.
 */
#include "layer.h"

#define PAGE 4096ul
#define SMALLEST 32ul
#define SIZES 7 /* 32 bytes to 2 KiB */

/* In front of every piece. Keeps the piece aligned to 16 bytes. */
struct head {
    /* The next free piece of this size, while it is free. */
    struct head *next;
    /* Which size, or SIZES + the number of pages. */
    unsigned long kind;
};

static struct head *free_pieces[SIZES];

void *take_memory(unsigned long bytes)
{
    unsigned long kind = 0, size = SMALLEST;
    struct head *head;

    if (bytes > ~0ul - PAGE - sizeof(*head))
        return 0;
    bytes += sizeof(*head);
    if (bytes > SMALLEST << (SIZES - 1)) {
        unsigned long pages = (bytes + PAGE - 1) / PAGE;

        head = kernel->take_pages(pages);
        if (head == 0)
            return 0;
        head->kind = SIZES + pages;
        return head + 1;
    }
    while (size < bytes) {
        size *= 2;
        kind++;
    }
    if (free_pieces[kind] == 0) {
        char *page = kernel->take_pages(1);

        if (page == 0)
            return 0;
        for (unsigned long place = 0; place < PAGE; place += size) {
            head = (struct head *)(page + place);
            head->next = free_pieces[kind];
            free_pieces[kind] = head;
        }
    }
    head = free_pieces[kind];
    free_pieces[kind] = head->next;
    head->kind = kind;
    return head + 1;
}

void return_memory(void *memory)
{
    struct head *head;

    if (memory == 0)
        return;
    head = (struct head *)memory - 1;
    if (head->kind >= SIZES) {
        kernel->return_pages(head, head->kind - SIZES);
        return;
    }
    head->next = free_pieces[head->kind];
    free_pieces[head->kind] = head;
}
