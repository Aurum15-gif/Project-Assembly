/* Tests of the parts that need no card and no kernel. They run as an ordinary program. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "layer.h"

static int failures;
static long pages_in_use;

static void check(int is_right, const char *what)
{
    if (!is_right) {
        printf("wrong: %s\n", what);
        failures++;
    }
}

static int print(char *buffer, unsigned long room, const char *format, ...)
{
    va_list values;
    int length;

    va_start(values, format);
    length = print_into(buffer, room, format, values);
    va_end(values);
    return length;
}

/* The C library says what is right. */
#define SAME(room, ...) do { \
    char ours[80], theirs[80]; \
    memset(ours, 'x', sizeof(ours)); \
    memset(theirs, 'x', sizeof(theirs)); \
    int length = print(ours, room, __VA_ARGS__); \
    check(length == snprintf(theirs, room, __VA_ARGS__), #__VA_ARGS__ ": length"); \
    check(memcmp(ours, theirs, sizeof(ours)) == 0, #__VA_ARGS__); \
} while (0)

#pragma GCC diagnostic ignored "-Wformat"
#pragma GCC diagnostic ignored "-Wformat-truncation"

static void test_text(void)
{
    SAME(80, "plain, 100%%");
    SAME(80, "%d %i %u", -5, 0, 4000000000u);
    SAME(80, "[%5d] [%-5d] [%05d] [%+d] [% d]", -42, -42, -42, 42, 42);
    SAME(80, "%x %X %#x %#010x %#x", 0xabcu, 0xabcu, 0xabcu, 0xabcu, 0u);
    SAME(80, "%04x:%02x:%02x.%x", 0, 1, 0, 0);
    SAME(80, "%lld %llu %lx", -5000000000ll, 18446744073709551615ull, 1ul << 40);
    SAME(80, "%hhd %hhu %hd %hu", 300, 300, 70000, 70000);
    SAME(80, "%zu %o", (size_t)7, 8u);
    SAME(80, "%ld %d", -9223372036854775807l - 1, -2147483647 - 1);
    SAME(80, "%.5d [%8.3d] [%-8.3d] [%.0d]", 42, 42, 42, 0);
    SAME(80, "[%s] [%6s] [%-6s] [%.2s] [%*s] [%-*s]", "one", "two", "three", "four", 5, "x", 4, "y");
    SAME(80, "[%*d]", -6, 7);
    SAME(80, "%c%c", 'a', 'b');
    SAME(80, "%p", (void *)0xffffffff80001000ul);
    SAME(6, "cut off here %d", 1);
    SAME(1, "%s", "nothing fits");
    SAME(0, "%s", "nothing is written");
}

static void *take_pages(unsigned long count)
{
    pages_in_use += count;
    return aligned_alloc(4096, count * 4096);
}

static void return_pages(void *start, unsigned long count)
{
    pages_in_use -= count;
    free(start);
}

static struct schedule schedule;
static unsigned long tell_time(void);
static const struct kernel fake = { .now = tell_time, .take_pages = take_pages, .return_pages = return_pages, .schedule = &schedule };
const struct kernel *kernel = &fake;

static void test_memory(void)
{
    enum { PIECES = 500 };
    unsigned char *pieces[PIECES];
    long before;

    for (int round = 0; round < 2; round++) {
        for (int number = 0; number < PIECES; number++) {
            unsigned long bytes = number * 7;

            pieces[number] = take_memory(bytes);
            check(pieces[number] && (unsigned long)pieces[number] % 16 == 0, "a piece is aligned");
            memset(pieces[number], number, bytes);
        }
        for (int number = 0; number < PIECES; number++) {
            for (int place = 0; place < number * 7; place++)
                check(pieces[number][place] == (unsigned char)number, "no piece overlaps another");
            return_memory(pieces[number]);
        }
        if (round == 0)
            before = pages_in_use;
    }
    check(pages_in_use == before, "what was returned is used again");
    pieces[0] = take_memory(100000);
    check(pages_in_use == before + 25, "a large piece has its own pages");
    return_memory(pieces[0]);
    check(pages_in_use == before, "they are given back");
    return_memory(0);
    check(take_memory(~0ul - 8) == 0, "too much is refused");
}

/* A core whose card signals in the third step of the check, unless it is broken. */
static int is_broken, answers;
static char said[200];

void *signalling_card(void) { return &answers; }

void say(const char *format, ...)
{
    va_list values;

    va_start(values, format);
    print_into(said, sizeof(said), format, values);
    va_end(values);
}

unsigned char rm_isr(void *stack, void *card, unsigned int *has_more)
{
    answers += card == &answers;
    return 1;
}

unsigned int __real_osVerifySystemEnvironment(void *gpu)
{
    for (int step = 1; step <= 5 && !answers; step++) {
        schedule.signal = step == 3 && !is_broken;
        look_for_signal();
        check(answers == (step == 3 && !is_broken), "a signal reaches the core in the step in which it comes");
    }
    return answers ? 0 : 0x45;
}

unsigned int __wrap_osVerifySystemEnvironment(void *gpu);

static void test_signals(void)
{
    check(__wrap_osVerifySystemEnvironment(0) == 0 && answers == 1 && !said[0], "the check hears the card");
    schedule.signal = 1;
    look_for_signal();
    check(answers == 1 && schedule.signal == 1, "after the check, the kernel reports signals");
    answers = 0;
    is_broken = 1;
    check(__wrap_osVerifySystemEnvironment(0) == 0x45 && strstr(said, "0x45: 0 came"), "a silent card is reported");
}

/* What the part for monitors calls. */
struct nvkms_ref_ptr;
struct nvkms_timer_t;
typedef void work_of_timer(void *object, unsigned int number);
struct nvkms_ref_ptr *nvkms_alloc_ref_ptr(void *object);
void nvkms_free_ref_ptr(struct nvkms_ref_ptr *link);
struct nvkms_timer_t *nvkms_alloc_timer(work_of_timer *work, void *object, unsigned int number, unsigned long microseconds);
unsigned char nvkms_alloc_timer_with_ref_ptr(work_of_timer *work, struct nvkms_ref_ptr *link, unsigned int number,
                                             unsigned long microseconds);
void nvkms_free_timer(struct nvkms_timer_t *timer);

static unsigned long now;
static char order[16];
static struct nvkms_timer_t *own;

static unsigned long tell_time(void) { return now; }
void plan_work(void) { }

static void note(void *object, unsigned int number)
{
    check(object == order, "the work gets its object");
    order[strlen(order)] = 'a' + number;
}

static void free_itself(void *object, unsigned int number)
{
    note(object, number);
    nvkms_free_timer(own);
    nvkms_alloc_timer_with_ref_ptr(note, nvkms_alloc_ref_ptr(order), 5, 100);
}

static void test_later(void)
{
    struct nvkms_ref_ptr *link = nvkms_alloc_ref_ptr(order), *gone = nvkms_alloc_ref_ptr(order);
    struct nvkms_timer_t *stopped, *done;

    now = 7000;
    check(next_screen_work() == NEVER, "at first there is nothing to do");
    done = nvkms_alloc_timer(note, order, 2, 3);
    stopped = nvkms_alloc_timer(note, order, 9, 1);
    nvkms_alloc_timer_with_ref_ptr(note, link, 1, 2);
    nvkms_alloc_timer_with_ref_ptr(note, gone, 9, 2);
    nvkms_alloc_timer_with_ref_ptr(note, link, 3, 3);
    own = nvkms_alloc_timer(free_itself, order, 4, 4);
    nvkms_alloc_timer(note, order, 0, 0);
    check(next_screen_work() == 7000, "work without a time is due at once");
    nvkms_free_timer(stopped);
    nvkms_free_ref_ptr(gone);
    do_screen_work(9999);
    check(!strcmp(order, "ab"), "only what is due is done, without what was stopped or is gone");
    check(next_screen_work() == 10000, "the next one says when");
    nvkms_free_ref_ptr(link);
    do_screen_work(11000);
    nvkms_free_timer(done);
    check(!strcmp(order, "abce"), "the order is that of their times");
    check(next_screen_work() == 107000, "work can plan more");
    do_screen_work(NEVER);
    check(!strcmp(order, "abcef") && next_screen_work() == NEVER, "all is done");
}

int main(void)
{

    test_text();
    test_memory();
    test_signals();
    test_later();
    printf("driver layer: %d failures\n", failures);
    return failures != 0;
}
