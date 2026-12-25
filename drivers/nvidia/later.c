/*
 * Work that the part for monitors (screen.c) wants done later. The names come from
 * nvidia-modeset-os-interface.h.
 */
#include "layer.h"

/* NVIDIA's, declared here because the test has no NVIDIA headers. */
typedef void nvkms_timer_proc_t(void *object, unsigned int number);

/* An object that may be gone when a timer for it ends. */
struct nvkms_ref_ptr {
    long users;
    void *object;
};

struct nvkms_ref_ptr *nvkms_alloc_ref_ptr(void *object)
{
    struct nvkms_ref_ptr *link = take_memory(sizeof(*link));

    if (link) {
        link->users = 1;
        link->object = object;
    }
    return link;
}

void nvkms_inc_ref(struct nvkms_ref_ptr *link) { link->users++; }

void *nvkms_dec_ref(struct nvkms_ref_ptr *link)
{
    void *object = link->object;

    if (--link->users == 0)
        return_memory(link);
    return object;
}

void nvkms_free_ref_ptr(struct nvkms_ref_ptr *link)
{
    if (link) {
        link->object = 0;
        nvkms_dec_ref(link);
    }
}

/* Work for later. It is done by the kernel's next call for work, never in the middle of something. */
struct nvkms_timer_t {
    /* The next one in the list ends at the same time or later. */
    struct nvkms_timer_t *next;
    unsigned long end;
    nvkms_timer_proc_t *work;
    void *object;
    unsigned int number;
    /* The object is a link, and nobody else knows of the timer. */
    unsigned char is_link;
    /* Whether it is in the list. */
    unsigned char runs;
};

static struct nvkms_timer_t *timers;

static struct nvkms_timer_t *start_timer(nvkms_timer_proc_t *work, void *object, unsigned int number, unsigned long microseconds,
                                         unsigned char is_link)
{
    struct nvkms_timer_t *timer = take_memory(sizeof(*timer)), **place = &timers;

    if (!timer)
        return 0;
    timer->end = kernel->now() + microseconds * 1000;
    timer->work = work;
    timer->object = object;
    timer->number = number;
    timer->is_link = is_link;
    timer->runs = 1;
    while (*place && (*place)->end <= timer->end)
        place = &(*place)->next;
    timer->next = *place;
    *place = timer;
    plan_work();
    return timer;
}

struct nvkms_timer_t *nvkms_alloc_timer(nvkms_timer_proc_t *work, void *object, unsigned int number, unsigned long microseconds)
{
    return start_timer(work, object, number, microseconds, 0);
}

unsigned char nvkms_alloc_timer_with_ref_ptr(nvkms_timer_proc_t *work, struct nvkms_ref_ptr *link, unsigned int number,
                                             unsigned long microseconds)
{
    if (!start_timer(work, link, number, microseconds, 1))
        return 0;
    nvkms_inc_ref(link);
    return 1;
}

void nvkms_free_timer(struct nvkms_timer_t *timer)
{
    if (!timer)
        return;
    if (timer->runs) {
        struct nvkms_timer_t **place = &timers;

        while (*place != timer)
            place = &(*place)->next;
        *place = timer->next;
    }
    return_memory(timer);
}

unsigned long next_screen_work(void) { return timers ? timers->end : NEVER; }

void do_screen_work(unsigned long now)
{
    while (timers && timers->end <= now) {
        struct nvkms_timer_t *timer = timers;
        /* The work may free the timer. */
        nvkms_timer_proc_t *work = timer->work;
        void *object = timer->object;
        unsigned int number = timer->number;

        timers = timer->next;
        timer->runs = 0;
        if (timer->is_link) {
            object = nvkms_dec_ref(object);
            return_memory(timer);
            if (!object)
                continue;
        }
        work(object, number);
    }
}
