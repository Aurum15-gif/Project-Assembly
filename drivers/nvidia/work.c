/*
 * What the core does later: after a while, when the card asks for it, or once the call in
 * progress has ended. The kernel calls for that as soon as the schedule says so.
 */
#include "system.h"

#define STATUS_AND_COMMAND 4
#define NO_LINE (1u << 10)
#define HAS_LIST (1u << 20)
#define LIST 0x34
#define MESSAGES 5
#define MESSAGES_ON (1u << 16)
#define SEVERAL_MESSAGES (7u << 20)
#define LONG_ADDRESS (1u << 23)

/* Pieces of work, the oldest first. */
struct work {
    struct work *next;
    void *what;
};

static struct work *first, **last = &first;
static unsigned long pieces;

struct nv_nano_timer {
    struct nv_nano_timer *next;
    nv_state_t *nv;
    void *event;
    /* When it ends, or NEVER. */
    unsigned long end;
};

static struct nv_nano_timer *timers;

#define SECOND 1000000000ul
/* The core looks after its channels once a second. */
static struct nv_nano_timer watch;

void plan_work(void)
{
    unsigned long due = first ? 0 : next_screen_work();

    for (struct nv_nano_timer *timer = timers; timer; timer = timer->next) {
        if (timer->end < due)
            due = timer->end;
    }
    kernel->schedule->due = due;
}

NV_STATUS NV_API_CALL os_queue_work_item(struct os_work_queue *queue, void *what)
{
    struct work *work = take_memory(sizeof(*work));

    if (!work)
        return NV_ERR_NO_MEMORY;
    work->next = NULL;
    work->what = what;
    *last = work;
    last = &work->next;
    pieces++;
    plan_work();
    return NV_OK;
}

/* Nothing is thrown away, and all work is done in its turn. */
NvBool NV_API_CALL os_is_queue_flush_ongoing(struct os_work_queue *queue)
{
    return NV_FALSE;
}

void NV_API_CALL nv_create_nano_timer(nv_state_t *nv, void *event, nv_nano_timer_t **timer)
{
    struct nv_nano_timer *new = take_memory(sizeof(*new));

    if (new) {
        new->next = timers;
        new->nv = nv;
        new->event = event;
        new->end = NEVER;
        timers = new;
    }
    *timer = new;
}

void NV_API_CALL nv_start_nano_timer(nv_state_t *nv, nv_nano_timer_t *timer, NvU64 nanoseconds)
{
    timer->end = kernel->now() + nanoseconds;
    plan_work();
}

void NV_API_CALL nv_cancel_nano_timer(nv_state_t *nv, nv_nano_timer_t *timer)
{
    timer->end = NEVER;
    plan_work();
}

void NV_API_CALL nv_destroy_nano_timer(nv_state_t *nv, nv_nano_timer_t *timer)
{
    for (struct nv_nano_timer **place = &timers; *place; place = &(*place)->next) {
        if (*place == timer) {
            *place = timer->next;
            return_memory(timer);
            break;
        }
    }
    plan_work();
}

int NV_API_CALL nv_start_rc_timer(nv_state_t *nv)
{
    if (nv->rc_timer_enabled)
        return -1;
    nv->rc_timer_enabled = 1;
    if (!watch.nv) {
        watch.nv = nv;
        watch.next = timers;
        timers = &watch;
    }
    nv_start_nano_timer(nv, &watch, SECOND);
    return 0;
}

/* One timer that has ended. Its event may change the list. */
static struct nv_nano_timer *find_ended(unsigned long now)
{
    for (struct nv_nano_timer *timer = timers; timer; timer = timer->next) {
        if (timer->end <= now)
            return timer;
    }
    return NULL;
}

void *signalling_card(void) { return the_card(); }

/* The card has asked for attention. */
static void serve_card(nv_state_t *card)
{
    NvU32 faults = 0, has_more = 0;

    rm_gpu_handle_mmu_faults(NULL, card, &faults);
    rm_isr(NULL, card, &has_more);
    if (has_more)
        rm_isr_bh(NULL, card);
    if (faults)
        rm_isr_bh_unlocked(NULL, card);
}

void do_work(void)
{
    unsigned long now = kernel->now();
    struct nv_nano_timer *timer;

    if (kernel->schedule->signal) {
        /* First, so that a signal that comes meanwhile is not lost. */
        kernel->schedule->signal = 0;
        if (the_card())
            serve_card(the_card());
    }
    while ((timer = find_ended(now))) {
        timer->end = NEVER;
        if (timer != &watch)
            rm_run_nano_timer_callback(NULL, timer->nv, timer->event);
        else if (rm_run_rc_callback(NULL, timer->nv) == NV_OK)
            nv_start_nano_timer(timer->nv, timer, SECOND);
    }
    do_screen_work(now);
    /* What this work adds has to wait for the next call. */
    for (unsigned long count = pieces; count; count--) {
        struct work *work = first;
        void *what = work->what;

        first = work->next;
        if (!first)
            last = &first;
        pieces--;
        return_memory(work);
        rm_execute_work_item(NULL, what);
    }
    plan_work();
}

/*
 * A card asks for attention with a write to an address of the computer's choice. Others
 * choose the processor's; here it is a word in memory at which the kernel looks.
 */
int listen_to_card(nv_state_t *card)
{
    NvU32 place, entry = 0, status = 0, address = (unsigned long)&kernel->schedule->signal;

    os_pci_read_dword(card->handle, STATUS_AND_COMMAND, &status);
    if (!(status & HAS_LIST))
        return 0;
    os_pci_read_dword(card->handle, LIST, &place);
    /* No list is longer than the registers. */
    for (int count = 0; count < 48; count++) {
        place &= 0xFC;
        if (!place)
            return 0;
        os_pci_read_dword(card->handle, place, &entry);
        if ((entry & 0xFF) == MESSAGES)
            break;
        place = entry >> 8;
    }
    if ((entry & 0xFF) != MESSAGES)
        return 0;
    os_pci_write_dword(card->handle, place + 4, address);
    if (entry & LONG_ADDRESS)
        os_pci_write_dword(card->handle, place + 8, 0);
    /* The word becomes 1. */
    os_pci_write_dword(card->handle, place + (entry & LONG_ADDRESS ? 12 : 8), 1);
    os_pci_write_dword(card->handle, place, (entry & ~SEVERAL_MESSAGES) | MESSAGES_ON);
    os_pci_write_dword(card->handle, STATUS_AND_COMMAND, (status & 0xFFFF) | NO_LINE);
    card->flags |= NV_FLAG_USES_MSI;
    return 1;
}
