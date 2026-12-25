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

/* The part that shows pictures on monitors. Returns 0 if it cannot start. */
int start_screens(void);
/* What it knows an open file by, or 0. */
void *open_screens(void *file);
void close_screens(void *screens);
long control_screens(void *screens, unsigned int request, unsigned long address);
/* The same for a descriptor of the running program. */
void *find_screen(int descriptor);

/* Memory of the computer that the card uses too. */
#define PAGE 4096ul
struct shared;
void use_shared(struct shared *shared);
/* The last one frees it. */
void leave_shared(struct shared *shared);
unsigned long shared_pages(const struct shared *shared);
/* The real address of a page. */
unsigned long address_of(const struct shared *shared, unsigned long page);
enum caching shared_caching(const struct shared *shared);

/* What a program may map with an open file. */
struct window;
struct window *new_window(const nv_usermap_access_params_t *access, NvU32 protection, void *memory, NvU64 page);
void drop_window(struct window *window);
long find_mapping(const struct window *window, struct mapping *answer);

/* A request of a program. */
long serve_program(struct call *call);

#endif
