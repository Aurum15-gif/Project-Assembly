/* What the files of this layer share. */
#ifndef LAYER_H
#define LAYER_H

#include <stdarg.h>
#include "../kernel.h"

extern const struct kernel *kernel;

/* As vsnprintf in C. */
int print_into(char *buffer, unsigned long room, const char *format, va_list arguments);

/* As malloc and free in C. */
void *take_memory(unsigned long bytes);
void return_memory(void *memory);

/* Say why the driver cannot go on, and halt. */
void fail(const char *reason) __attribute__((noreturn));

/* The card, for the check of its signals, and a step of the core's waiting for one. */
void *signalling_card(void);
void look_for_signal(void);
/* Print as printf in C. */
void say(const char *format, ...) __attribute__((format(printf, 1, 2)));

#endif
