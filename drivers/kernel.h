/* What the kernel gives to a driver. kernel/rust/src/driver/kernel.rs has the same record. */
#ifndef PROJECT_RUST_KERNEL_H
#define PROJECT_RUST_KERNEL_H

/* Goes up with every change of the record. */
#define KERNEL_VERSION 1

struct caller {
    unsigned int process;
    unsigned int thread;
    unsigned int user;
    unsigned int is_administrator;
};

/*
 * One processor runs all drivers, with interrupts off, and each call runs to its end. So
 * a driver needs no protection against itself, and nothing can wait for another call.
 */
struct kernel {
    unsigned long version;
    void (*print)(const char *text, unsigned long length);
    /* Print the text and halt the computer. */
    void (*stop)(const char *text, unsigned long length) __attribute__((noreturn));
    /* Nanoseconds since the start. */
    unsigned long (*now)(void);
    /* Zeroed pages in a row that can be read and written, or 0. */
    void *(*take_pages)(unsigned long count);
    void (*return_pages)(void *start, unsigned long count);
    unsigned long (*random)(void);
    /* The program whose system call runs. */
    void (*caller)(struct caller *caller);
};

/* Each driver has this. It returns 0, or an error number of Linux below 0. */
long driver_start(const struct kernel *kernel);

#endif
