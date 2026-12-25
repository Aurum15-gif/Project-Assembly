/*
 * What NVIDIA's code expects from an operating system, for Project Rust. Its core is the
 * same on every system; the names here come from its os-interface.h and nv.h.
 */
#include "system.h"
#include "nvUnixVersion.h"

const struct kernel *kernel;

NvU64 os_page_size = 4096;
NvU64 os_max_page_size = 4096;
NvU64 os_page_mask = ~4095ul;
NvU8 os_page_shift = 12;
/* Encrypted memory and memory of other drivers: the target PC has none. */
NvBool os_cc_enabled = NV_FALSE;
NvBool os_cc_sev_snp_enabled = NV_FALSE;
NvBool os_cc_sme_enabled = NV_FALSE;
NvBool os_cc_snp_vtom_enabled = NV_FALSE;
NvBool os_cc_tdx_enabled = NV_FALSE;
NvBool os_dma_buf_enabled = NV_FALSE;
NvBool os_imex_channel_is_supported = NV_FALSE;
/* The device for requests that concern no single card. */
static nv_state_t control;

nv_state_t *NV_API_CALL nv_get_ctl_state(void)
{
    return &control;
}

/* Messages. */

static unsigned long length_of(const char *text)
{
    unsigned long length = 0;

    while (text[length])
        length++;
    return length;
}

static void print(const char *text)
{
    kernel->print(text, length_of(text));
}

void fail(const char *reason)
{
    print("The NVIDIA driver cannot go on: ");
    kernel->stop(reason, length_of(reason));
}

/* Called with the name of something from absent.h. */
__attribute__((used, noreturn)) static void is_absent(const char *name)
{
    print("The NVIDIA driver has no ");
    kernel->stop(name, length_of(name));
}

#define ABSENT(name) \
    asm(".pushsection .text." #name ", \"ax\"\n" \
        ".globl " #name "\n" #name ":\n" \
        "lea 1f(%rip), %rdi\n" \
        "and $-16, %rsp\n" \
        "call is_absent\n" \
        "1: .asciz \"" #name "\"\n" \
        ".popsection");
#include "absent.h"

void NV_API_CALL out_string(const char *text)
{
    print(text);
}

static int print_line(const char *format, va_list values)
{
    char line[512];
    int length = print_into(line, sizeof(line), format, values);

    print(line);
    return length;
}

int NV_API_CALL nv_printf(NvU32 level, const char *format, ...)
{
    va_list values;
    int length;

    if (level < NV_DBG_ERRORS)
        return 0;
    va_start(values, format);
    length = print_line(format, values);
    va_end(values);
    return length;
}

void say(const char *format, ...)
{
    va_list values;

    va_start(values, format);
    print_line(format, values);
    va_end(values);
}

NV_STATUS NV_API_CALL nv_log_error(nv_state_t *nv, NvU32 number, const char *format, va_list values)
{
    nv_printf(NV_DBG_ERRORS, "NVRM: Xid %u: ", number);
    print_line(format, values);
    print("\n");
    return NV_OK;
}

NvS32 NV_API_CALL os_snprintf(char *buffer, NvU32 room, const char *format, ...)
{
    va_list values;
    int length;

    va_start(values, format);
    length = print_into(buffer, room, format, values);
    va_end(values);
    return length;
}

void NV_API_CALL os_dbg_init(void) { }
void NV_API_CALL os_dbg_set_level(NvU32 level) { }
void NV_API_CALL os_dbg_breakpoint(void) { }
void NV_API_CALL os_dump_stack(void) { }
/* Records for a report after a crash: there is none. */
void NV_API_CALL os_add_record_for_crashLog(void *record, NvU32 bytes) { }
void NV_API_CALL os_delete_record_for_crashLog(void *record) { }

void NV_API_CALL os_bug_check(NvU32 number, const char *reason)
{
    fail(reason);
}

/* Memory. */

void *memcpy(void *to, const void *from, unsigned long count)
{
    void *start = to;

    asm volatile("rep movsb" : "+D"(to), "+S"(from), "+c"(count) : : "memory");
    return start;
}

void *memset(void *to, int value, unsigned long count)
{
    void *start = to;

    asm volatile("rep stosb" : "+D"(to), "+c"(count) : "a"(value) : "memory");
    return start;
}

NV_STATUS NV_API_CALL os_alloc_mem(void **memory, NvU64 bytes)
{
    *memory = take_memory(bytes);
    return *memory ? NV_OK : NV_ERR_NO_MEMORY;
}

void NV_API_CALL os_free_mem(void *memory)
{
    return_memory(memory);
}

void *NV_API_CALL os_mem_copy(void *to, const void *from, NvU32 count)
{
    return memcpy(to, from, count);
}

void *NV_API_CALL os_mem_set(void *to, NvU8 value, NvU32 count)
{
    return memset(to, value, count);
}

char *NV_API_CALL os_string_copy(char *to, const char *from)
{
    return memcpy(to, from, length_of(from) + 1);
}

NvS32 NV_API_CALL os_mem_cmp(const NvU8 *one, const NvU8 *other, NvU32 count)
{
    for (; count; count--, one++, other++) {
        if (*one != *other)
            return *one - *other;
    }
    return 0;
}

NV_STATUS NV_API_CALL os_flush_cpu_cache_all(void)
{
    asm volatile("wbinvd" : : : "memory");
    return NV_OK;
}

NV_STATUS NV_API_CALL os_flush_user_cache(void)
{
    return NV_ERR_NOT_SUPPORTED;
}

void NV_API_CALL os_flush_cpu_write_combine_buffer(void)
{
    asm volatile("sfence" : : : "memory");
}

NvU64 NV_API_CALL os_get_reclaimable_memory_usage(void)
{
    return 0;
}

/* Time. */

NvU64 NV_API_CALL os_get_monotonic_time_ns(void)
{
    return kernel->now();
}

NvU64 NV_API_CALL os_get_monotonic_time_ns_hr(void)
{
    return kernel->now();
}

NvU64 NV_API_CALL os_get_monotonic_tick_resolution_ns(void)
{
    return 1;
}

/* NVIDIA uses this only to measure how long something took. */
NV_STATUS NV_API_CALL os_get_system_time(NvU32 *seconds, NvU32 *microseconds)
{
    NvU64 now = kernel->now();

    *seconds = now / 1000000000;
    *microseconds = now % 1000000000 / 1000;
    return NV_OK;
}

static void wait_for(NvU64 nanoseconds)
{
    NvU64 start = kernel->now();

    while (kernel->now() - start < nanoseconds)
        asm volatile("pause");
}

NV_STATUS NV_API_CALL os_delay(NvU32 milliseconds)
{
    wait_for(milliseconds * 1000000ull);
    return NV_OK;
}

NV_STATUS NV_API_CALL os_delay_us(NvU32 microseconds)
{
    wait_for(microseconds * 1000ull);
    look_for_signal();
    return NV_OK;
}

NV_STATUS NV_API_CALL os_schedule(void)
{
    asm volatile("pause");
    return NV_OK;
}

/* Cycles of the time stamp counter in a second. */
NvU64 NV_API_CALL os_get_cpu_frequency(void)
{
    static NvU64 frequency;

    if (frequency == 0) {
        NvU64 cycles = __builtin_ia32_rdtsc();

        wait_for(10000000);
        frequency = (__builtin_ia32_rdtsc() - cycles) * 100;
    }
    return frequency;
}

NV_STATUS NV_API_CALL os_get_random_bytes(NvU8 *bytes, NvU16 count)
{
    while (count) {
        NvU64 word = kernel->random();

        for (int place = 0; place < 8 && count; place++, count--)
            *bytes++ = word >> place * 8;
    }
    return NV_OK;
}

/*
 * Locks. Every call into the driver runs to its end alone, so whoever finds a lock taken
 * took it itself and would wait for ever.
 */

struct lock {
    /* How many may still take it; readers and writers: 0, the readers, or -1. */
    long count;
};

static void *new_lock(long count)
{
    struct lock *lock = take_memory(sizeof(*lock));

    if (lock)
        lock->count = count;
    return lock;
}

static NvBool take(struct lock *lock)
{
    if (lock->count == 0)
        return NV_FALSE;
    lock->count--;
    return NV_TRUE;
}

NV_STATUS NV_API_CALL os_alloc_spinlock(void **lock)
{
    *lock = new_lock(1);
    return *lock ? NV_OK : NV_ERR_NO_MEMORY;
}

void NV_API_CALL os_free_spinlock(void *lock)
{
    return_memory(lock);
}

NvU64 NV_API_CALL os_acquire_spinlock(void *lock)
{
    if (!take(lock))
        fail("it waits for its own spinlock");
    return 0;
}

void NV_API_CALL os_release_spinlock(void *lock, NvU64 interrupts)
{
    ((struct lock *)lock)->count++;
}

NV_STATUS NV_API_CALL os_alloc_mutex(void **lock)
{
    return os_alloc_spinlock(lock);
}

void NV_API_CALL os_free_mutex(void *lock)
{
    return_memory(lock);
}

NV_STATUS NV_API_CALL os_acquire_mutex(void *lock)
{
    if (!take(lock))
        fail("it waits for its own mutex");
    return NV_OK;
}

void NV_API_CALL os_release_mutex(void *lock)
{
    ((struct lock *)lock)->count++;
}

void *NV_API_CALL os_alloc_semaphore(NvU32 count)
{
    return new_lock(count);
}

void NV_API_CALL os_free_semaphore(void *lock)
{
    return_memory(lock);
}

NV_STATUS NV_API_CALL os_acquire_semaphore(void *lock)
{
    if (!take(lock))
        fail("it waits for its own semaphore");
    return NV_OK;
}

NV_STATUS NV_API_CALL os_release_semaphore(void *lock)
{
    ((struct lock *)lock)->count++;
    return NV_OK;
}

NvBool NV_API_CALL os_semaphore_may_sleep(void)
{
    return NV_TRUE;
}

void *NV_API_CALL os_alloc_rwlock(void)
{
    return new_lock(0);
}

void NV_API_CALL os_free_rwlock(void *lock)
{
    return_memory(lock);
}

NV_STATUS NV_API_CALL os_cond_acquire_rwlock_read(void *lock)
{
    struct lock *it = lock;

    if (it->count < 0)
        return NV_ERR_TIMEOUT_RETRY;
    it->count++;
    return NV_OK;
}

NV_STATUS NV_API_CALL os_cond_acquire_rwlock_write(void *lock)
{
    struct lock *it = lock;

    if (it->count != 0)
        return NV_ERR_TIMEOUT_RETRY;
    it->count = -1;
    return NV_OK;
}

NV_STATUS NV_API_CALL os_acquire_rwlock_read(void *lock)
{
    if (os_cond_acquire_rwlock_read(lock) != NV_OK)
        fail("it waits for its own writer");
    return NV_OK;
}

NV_STATUS NV_API_CALL os_acquire_rwlock_write(void *lock)
{
    if (os_cond_acquire_rwlock_write(lock) != NV_OK)
        fail("it waits for its own readers");
    return NV_OK;
}

void NV_API_CALL os_release_rwlock_read(void *lock)
{
    ((struct lock *)lock)->count--;
}

void NV_API_CALL os_release_rwlock_write(void *lock)
{
    ((struct lock *)lock)->count = 0;
}

/* The computer and the running program. */

NvU32 NV_API_CALL os_get_cpu_count(void) { return 1; }
NvU32 NV_API_CALL os_get_cpu_number(void) { return 0; }
NvBool NV_API_CALL os_is_isr(void) { return NV_FALSE; }
NvBool NV_API_CALL os_is_efi_enabled(void) { return NV_TRUE; }
NvBool NV_API_CALL os_is_vgx_hyper(void) { return NV_FALSE; }
NvBool NV_API_CALL os_is_grid_supported(void) { return NV_FALSE; }
NvU32 NV_API_CALL os_get_grid_csp_support(void) { return 0; }
NvBool NV_API_CALL os_is_nvswitch_present(void) { return NV_FALSE; }
NvBool NV_API_CALL os_is_init_ns(void) { return NV_TRUE; }
NvBool NV_API_CALL os_pci_remove_supported(void) { return NV_FALSE; }
NvBool NV_API_CALL nv_is_chassis_notebook(void) { return NV_FALSE; }
NvBool NV_API_CALL nv_acpi_is_battery_present(void) { return NV_FALSE; }
NvBool NV_API_CALL nv_platform_supports_s0ix(void) { return NV_FALSE; }
NV_STATUS NV_API_CALL os_device_vm_present(void) { return NV_ERR_NOT_SUPPORTED; }

static struct caller running(void)
{
    struct caller caller;

    kernel->caller(&caller);
    return caller;
}

NvU32 NV_API_CALL os_get_current_process(void)
{
    return running().process;
}

NV_STATUS NV_API_CALL os_get_current_thread(NvU64 *thread)
{
    *thread = running().thread;
    return NV_OK;
}

void NV_API_CALL os_get_current_process_name(char *name, NvU32 room)
{
    os_snprintf(name, room, "process %u", running().process);
}

/* Which process owns an object of the core. */
void *NV_API_CALL os_get_pid_info(void)
{
    struct caller *owner = take_memory(sizeof(*owner));

    if (owner)
        *owner = running();
    return owner;
}

NV_STATUS NV_API_CALL os_find_ns_pid(void *owner, NvU32 *process)
{
    if (!owner || !process)
        return NV_ERR_INVALID_ARGUMENT;
    *process = ((struct caller *)owner)->process;
    return NV_OK;
}

void NV_API_CALL os_put_pid_info(void *owner)
{
    return_memory(owner);
}

NvU32 NV_API_CALL os_get_current_process_flags(void)
{
    return OS_CURRENT_PROCESS_FLAG_NONE;
}

NV_STATUS NV_API_CALL os_get_euid(NvU32 *user)
{
    *user = running().user;
    return NV_OK;
}

NvBool NV_API_CALL os_is_administrator(void)
{
    return running().is_administrator != 0;
}

NvBool NV_API_CALL os_check_access(RsAccessRight right)
{
    return (right == RS_ACCESS_NICE || right == RS_ACCESS_PERFMON) && running().is_administrator;
}

/*
 * Rights that a program shows by an open file under /proc/driver/nvidia/capabilities.
 * They are for servers that share a card. There are no such files, so nobody has them.
 */
struct nv_cap {
    char unused;
};

static nv_cap_t rights_of_servers;
nv_cap_t *nvidia_caps_root = &rights_of_servers;

nv_cap_t *NV_API_CALL os_nv_cap_create_dir_entry(nv_cap_t *parent, const char *name, int mode)
{
    return take_memory(sizeof(nv_cap_t));
}

nv_cap_t *NV_API_CALL os_nv_cap_create_file_entry(nv_cap_t *parent, const char *name, int mode)
{
    return take_memory(sizeof(nv_cap_t));
}

void NV_API_CALL os_nv_cap_destroy_entry(nv_cap_t *right)
{
    return_memory(right);
}

int NV_API_CALL os_nv_cap_validate_and_dup_fd(const nv_cap_t *right, int file)
{
    return -1;
}

/* There are no settings yet: NVIDIA's own values apply. */
NV_STATUS NV_API_CALL os_registry_init(void)
{
    return NV_OK;
}

/* The part for connections between several cards. */

void *nvlink_malloc(unsigned long bytes) { return take_memory(bytes); }
void nvlink_free(void *memory) { return_memory(memory); }
void *nvlink_memset(void *to, int value, unsigned long count) { return memset(to, value, count); }
void *nvlink_memcpy(void *to, const void *from, unsigned long count) { return memcpy(to, from, count); }
void nvlink_acquireLock(void *lock) { os_acquire_mutex(lock); }
void nvlink_releaseLock(void *lock) { os_release_mutex(lock); }
void nvlink_sleep(unsigned int milliseconds) { os_delay(milliseconds); }

void nvlink_assert(int expression)
{
    if (!expression)
        nv_printf(NV_DBG_ERRORS, "NVRM: a check of a connection between cards failed\n");
}

static long start(const struct kernel *given, void **has_card)
{
    if (given->version != KERNEL_VERSION)
        return -8; /* ENOEXEC */
    kernel = given;
    if (!rm_init_rm(NULL) || !rm_init_event_locks(NULL, &control)) {
        nv_printf(NV_DBG_ERRORS, "NVRM: the start failed\n");
        return -5; /* EIO */
    }
    nv_printf(NV_DBG_ERRORS, "NVRM: version " NV_VERSION_STRING " has started\n");
    find_card();
    if (!start_screens()) {
        nv_printf(NV_DBG_ERRORS, "NVRM: the part for monitors did not start\n");
        return -5; /* EIO */
    }
    *has_card = the_card();
    return 0;
}

long driver(struct call *call)
{
    switch (call->what) {
    case CALL_START:
        return start((const struct kernel *)call->argument, &call->file);
    case CALL_WORK:
        do_work();
        return 0;
    default:
        return serve_program(call);
    }
}
