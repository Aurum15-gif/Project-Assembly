/* NVIDIA's headers, for the files of the layer that need them. */
#ifndef SYSTEM_H
#define SYSTEM_H

#include <stdint.h>
#include "nv_stdarg.h"
/* The layer's half of nv.h, with the names of the core. On Linux, the system has this. */
#define __aligned(bytes) __attribute__((aligned(bytes)))
#define NVRM
#define NV_KERNEL_INTERFACE_LAYER
#include "nv.h"
#include "nv-ioctl.h"
#include "nv-ioctl-numbers.h"
#include "os-interface.h"
#include "layer.h"

void *memcpy(void *to, const void *from, unsigned long count);
void *memset(void *to, int value, unsigned long count);

/* Look for the card. */
void find_card(void);
/* It, or 0 if there is none that the driver knows. */
nv_state_t *the_card(void);

/* Start it, unless it runs already. Returns 0 or an error number below 0. */
long start_card(void);
/* Let it ask for attention. Returns 0 if it cannot. */
int listen_to_card(nv_state_t *card);
/* What the schedule says is due. */
void do_work(void);

/* A request of a program. */
long serve_program(struct call *call);

#endif
