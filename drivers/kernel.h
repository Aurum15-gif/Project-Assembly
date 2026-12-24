/* What the kernel gives to a driver. kernel/rust/src/driver/kernel.rs has the same record. */
#ifndef PROJECT_RUST_KERNEL_H
#define PROJECT_RUST_KERNEL_H

/* Goes up with every change of the record. */
#define KERNEL_VERSION 2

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
    /* Copy from and to its memory. They return 0, or -14 where it may not read or write. */
    long (*read_program)(void *to, unsigned long from, unsigned long count);
    long (*write_program)(unsigned long to, const void *from, unsigned long count);
    /* What the driver has stored for a file that is open in the program, or 0. */
    void *(*find_file)(int descriptor);
};

enum {
    /* The first call. The argument is the address of struct kernel, which stays there. */
    CALL_START,
    /* A program opens the device file with this number. The driver stores file. */
    CALL_OPEN,
    /* The last descriptor of an open file is gone. */
    CALL_CLOSE,
    /* An ioctl; the number is the request. */
    CALL_CONTROL,
};

/* The number of the device file that stands for no single card. */
#define CONTROL_FILE 255

/* What the kernel wants from a driver. */
struct call {
    unsigned int what;
    unsigned int number;
    void *file;
    unsigned long argument;
};

/* Each driver has this. It returns 0, or an error number of Linux below 0. */
long driver(struct call *call);

#endif
