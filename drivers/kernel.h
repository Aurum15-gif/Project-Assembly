/* What the kernel gives to a driver. kernel/rust/src/driver/kernel.rs has the same record. */
#ifndef PROJECT_RUST_KERNEL_H
#define PROJECT_RUST_KERNEL_H

/* Goes up with every change of the record. */
#define KERNEL_VERSION 8

struct caller {
    unsigned int process;
    unsigned int thread;
    unsigned int user;
    unsigned int is_administrator;
};

/* A graphics card. */
struct card {
    /* Bus, device and function, from bit 16, 11 and 8 on. */
    unsigned int place;
    /* Two registers with the vendor and the device, and two with those of the subsystem. */
    unsigned int vendor_device;
    unsigned int class_revision;
    unsigned int subsystem;
    /* The memory behind each of its registers from 0x10 on, or 0. */
    struct {
        unsigned long start;
        unsigned long bytes;
    } windows[6];
};

/* The picture on the screen: where it is, and its bytes in a row of pixels. */
struct picture {
    unsigned long start;
    unsigned int width;
    unsigned int height;
    unsigned int pitch;
};

/* How the processor keeps copies of memory that a device has or uses. */
enum caching {
    UNCACHED,
    WRITE_COMBINING,
    CACHED,
};

/* Memory with real addresses in a row. */
struct part {
    unsigned long start;
    unsigned long bytes;
};

/* As many parts as fit in 64 KiB. */
#define MOST_PARTS 4094

/*
 * What a program gets that calls mmap. The kernel wants to know what lies from this offset
 * on. If the driver has more than fits, the kernel asks again.
 */
struct mapping {
    unsigned long offset;
    /* The whole length of the mapping. */
    unsigned long bytes;
    enum caching caching;
    /* Else it is memory that take_card_pages gave. It stays until no program maps it. */
    unsigned int is_device;
    unsigned int may_write;
    unsigned int count;
    struct part parts[MOST_PARTS];
};

/* What poll says about an open file. */
enum news {
    /* Everything was read. */
    NO_NEWS,
    /* Until all is read. */
    NEWS,
    /* Until a program has heard of it. */
    NEWS_ONCE,
};

#define NEVER (~0ul)

/*
 * When the driver wants CALL_WORK. The kernel looks at this between two programs, and at
 * least every millisecond while one computes. It is at its real address below 4 GiB, so
 * that a device can write to it.
 */
struct schedule {
    /* From this time on, in nanoseconds since the start, or NEVER. */
    unsigned long due;
    /* As soon as this is not 0. */
    volatile unsigned int signal;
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
    /* The first graphics card of a vendor. Returns 0 if there is one. */
    long (*find_card)(unsigned int vendor, struct card *card);
    /* The registers of PCI below 256. They return 0 if the place and offset are right. */
    long (*read_config)(unsigned int place, unsigned int offset, unsigned int *value);
    long (*write_config)(unsigned int place, unsigned int offset, unsigned int value);
    /* Map pages of a device in a row, or return 0. return_pages ends that. */
    void *(*show_device)(unsigned long physical, unsigned long count, enum caching caching);
    /*
     * As take_pages, for memory that a card uses. Its real addresses are in a row and
     * aligned within each group of so many pages.
     */
    void *(*take_card_pages)(unsigned long count, unsigned long group, enum caching caching);
    /* The real address of memory that the driver has, or 0. */
    unsigned long (*find_physical)(const void *address);
    struct schedule *schedule;
    /* The file with this path on the disk, and its size, or an error number below 0. It is
     * known only until the call of the driver ends. */
    long (*find_path)(const char *path, unsigned long *bytes);
    /* Read its first bytes. Returns 0, or an error number below 0. */
    long (*read_file)(long file, void *to, unsigned long count);
    /* The start is 0 if there is none. */
    void (*find_picture)(struct picture *picture);
    /* There is news for those who wait for an open file, as the driver knows it. */
    void (*tell)(void *file, enum news news);
    /*
     * Keep the pages of the running program from this address on for a card, and store their
     * real addresses. They stay where they are, even if the program unmaps them, until
     * leave_pages gets the same list. If this fails, no page is kept.
     */
    long (*keep_pages)(unsigned long program, unsigned long count, int may_write, unsigned long *addresses);
    void (*leave_pages)(const unsigned long *addresses, unsigned long count);
};

enum {
    /*
     * The first call. The argument is the address of struct kernel, which stays there. The
     * driver stores in file whether it has a card.
     */
    CALL_START,
    /* A program opens the device file with this number. The driver stores file. */
    CALL_OPEN,
    /* The last descriptor of an open file is gone. */
    CALL_CLOSE,
    /* An ioctl; the number is the request. */
    CALL_CONTROL,
    /* The schedule says that there is something to do. No program has asked for it. */
    CALL_WORK,
    /* mmap; the argument is the address of struct mapping. */
    CALL_MAP,
};

/* The number of the device file that stands for no single card. */
#define CONTROL_FILE 255
/* The number of the one that stands for the monitors. */
#define SCREENS_FILE 254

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
