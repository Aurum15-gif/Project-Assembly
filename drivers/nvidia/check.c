/*
 * While the card starts, the core checks that its signals arrive: it asks the card for one
 * and waits in short steps. The kernel would report the signal only after the call, so
 * each of these steps looks for it. The linker puts this function around the core's.
 */
#include "layer.h"

/* The core's, declared here because the test has no NVIDIA headers. */
unsigned int __real_osVerifySystemEnvironment(void *gpu);
unsigned int __wrap_osVerifySystemEnvironment(void *gpu);
unsigned char rm_isr(void *stack, void *card, unsigned int *has_more);

static void *checked;
static unsigned int signals, understood;

unsigned int __wrap_osVerifySystemEnvironment(void *gpu)
{
    unsigned int status;

    signals = understood = 0;
    checked = signalling_card();
    status = __real_osVerifySystemEnvironment(gpu);
    checked = 0;
    if (status)
        say("NVRM: the check of the card's signals failed with 0x%x: %u came, %u understood\n", status, signals, understood);
    return status;
}

/*
 * Only during the check: at other times the core may keep a lock from here until it has
 * done the rest, for which the step that waits might wait too.
 */
void look_for_signal(void)
{
    unsigned int has_more = 0;

    if (!checked || !kernel->schedule->signal)
        return;
    kernel->schedule->signal = 0;
    signals++;
    if (rm_isr(0, checked, &has_more))
        understood++;
}
