/*
 * The device files, through which NVIDIA's libraries use the driver. The requests that
 * concern no core are answered here, as NVIDIA's nv.c does on Linux.
 */
#include "system.h"

#define EIO 5
#define ENOMEM 12
#define EFAULT 14
#define ENODEV 19
#define EINVAL 22

/* The most descriptors that a program can have. */
#define MOST_DESCRIPTORS 1024

#define NUMBER_OF(request) ((request) & 0xFF)
#define SIZE_OF(request) ((request) >> 16 & 0x3FFF)

/* What a program has opened. It lasts as long as someone uses it. */
struct file {
    nv_file_private_t core;
    nv_state_t *device;
    /* The descriptors count as one, and so does each use by the core. */
    int users;
    struct file *next_unused;
};

/*
 * Files that nobody uses any more. The core gives up a file in the middle of its work,
 * and calling it again there would confuse it, so they wait until it is done.
 */
static struct file *unused;

static void leave(struct file *file)
{
    if (--file->users == 0) {
        file->next_unused = unused;
        unused = file;
    }
}

static void remove_unused(void)
{
    while (unused) {
        struct file *file = unused;

        unused = file->next_unused;
        rm_cleanup_file_private(NULL, file->device, &file->core);
        return_memory(file);
    }
}

static long open_file(unsigned int number, struct file **answer)
{
    struct file *file;

    if (number != CONTROL_FILE) {
        long result = number == 0 && the_card() ? start_card() : -ENODEV;

        if (result)
            return result;
    }
    file = take_memory(sizeof(*file));
    if (!file)
        return -ENOMEM;
    memset(file, 0, sizeof(*file));
    file->device = the_card();
    if (number == CONTROL_FILE) {
        file->device = nv_get_ctl_state();
        file->device->flags |= NV_FLAG_INITIALIZED | NV_FLAG_CONTROL;
    }
    file->users = 1;
    *answer = file;
    return 0;
}

nv_file_private_t *NV_API_CALL nv_get_file_private(NvS32 descriptor, NvBool is_control, void **owner)
{
    struct file *file = kernel->find_file(descriptor);

    if (!file || (file->device == nv_get_ctl_state()) != !!is_control)
        return NULL;
    file->users++;
    *owner = file;
    return &file->core;
}

void NV_API_CALL nv_put_file_private(void *owner)
{
    leave(owner);
}

/* Whether what the core knows as an open file belongs to a card. */
NvBool NV_API_CALL nv_match_gpu_os_info(nv_state_t *nv, void *file)
{
    return file && ((struct file *)file)->device == nv;
}

/* Whether the running program has opened the file of a card. */
NvBool NV_API_CALL nv_is_gpu_accessible(nv_state_t *nv)
{
    for (int descriptor = 0; descriptor < MOST_DESCRIPTORS; descriptor++) {
        struct file *file = kernel->find_file(descriptor);

        if (file && file->device == nv)
            return NV_TRUE;
    }
    return NV_FALSE;
}

/* The core stops programs from using a card's memory while it is off, which it never is. */
void NV_API_CALL nv_acquire_mmap_lock(nv_state_t *nv) { }
void NV_API_CALL nv_release_mmap_lock(nv_state_t *nv) { }
void NV_API_CALL nv_set_safe_to_mmap_locked(nv_state_t *nv, NvBool is_safe) { }
NvBool NV_API_CALL nv_get_all_mappings_revoked_locked(nv_state_t *nv) { return NV_FALSE; }
NV_STATUS NV_API_CALL nv_revoke_gpu_mappings(nv_state_t *nv) { return NV_ERR_NOT_SUPPORTED; }

/* The next piece of news for a program. There are none yet. */
int NV_API_CALL nv_get_event(nv_file_private_t *file, nv_event_t *event, NvU32 *has_more)
{
    return NV_ERR_GENERIC;
}

NV_STATUS NV_API_CALL os_memcpy_from_user(void *to, const void *from, NvU32 count)
{
    return kernel->read_program(to, (unsigned long)from, count) ? NV_ERR_INVALID_ADDRESS : NV_OK;
}

NV_STATUS NV_API_CALL os_memcpy_to_user(void *to, const void *from, NvU32 count)
{
    return kernel->write_program((unsigned long)to, from, count) ? NV_ERR_INVALID_ADDRESS : NV_OK;
}

/* Whether the size that a request names is right. */
static int has_right_size(unsigned int number, unsigned int size)
{
    NV_STATUS status = rm_validate_ioctls(number, size);

    if (status != NV_ERR_INVALID_COMMAND)
        return status == NV_OK;
    switch (number) {
    case NV_ESC_CHECK_VERSION_STR:
        return size == sizeof(nv_ioctl_rm_api_version_t);
    case NV_ESC_IOCTL_XFER_CMD:
        return size == sizeof(nv_ioctl_xfer_t);
    case NV_ESC_ATTACH_GPUS_TO_FD:
        return size && size % sizeof(NvU32) == 0;
    case NV_ESC_CARD_INFO:
        return size && size % sizeof(nv_ioctl_card_info_t) == 0;
    case NV_ESC_SYS_PARAMS:
        return size == sizeof(nv_ioctl_sys_params_t);
    case NV_ESC_WAIT_OPEN_COMPLETE:
        return size == sizeof(nv_ioctl_wait_open_complete_t);
    case NV_ESC_NUMA_INFO:
        return size == sizeof(nv_ioctl_numa_info_t);
    default:
        return 0;
    }
}

static void describe(nv_ioctl_card_info_t *answer)
{
    const nv_state_t *card = the_card();

    if (!card)
        return;
    answer->valid = NV_TRUE;
    answer->pci_info = card->pci_info;
    answer->gpu_id = card->gpu_id;
    answer->interrupt_line = card->interrupt_line;
    answer->reg_address = card->regs->cpu_address;
    answer->reg_size = card->regs->size;
    answer->fb_address = card->fb->cpu_address;
    answer->fb_size = card->fb->size;
}

static long answer(struct file *file, unsigned int number, void *data, unsigned int size)
{
    /* The size that Linux adds memory of a card in, which the target PC never does. */
    static NvU64 memory_block;
    NvU32 *cards = data;
    int is_card = file->device == the_card();

    switch (number) {
    /* These are for the control file only, and one only for a card. */
    case NV_ESC_CARD_INFO:
    case NV_ESC_ATTACH_GPUS_TO_FD:
    case NV_ESC_CHECK_VERSION_STR:
    case NV_ESC_SYS_PARAMS:
        if (is_card)
            return -EINVAL;
        break;
    case NV_ESC_NUMA_INFO:
        if (!is_card)
            return -EINVAL;
    }
    switch (number) {
    case NV_ESC_CARD_INFO:
        memset(data, 0, size);
        describe(data);
        return 0;
    case NV_ESC_ATTACH_GPUS_TO_FD:
        for (unsigned int place = 0; place < size / sizeof(*cards); place++) {
            if (cards[place] && (!the_card() || cards[place] != the_card()->gpu_id || start_card()))
                return -EINVAL;
        }
        return 0;
    case NV_ESC_CHECK_VERSION_STR:
        return rm_perform_version_check(NULL, data, size) == NV_OK ? 0 : -EINVAL;
    case NV_ESC_SYS_PARAMS: {
        nv_ioctl_sys_params_t *given = data;

        if (memory_block && memory_block != given->memblock_size)
            return -16; /* EBUSY */
        memory_block = given->memblock_size;
        return 0;
    }
    case NV_ESC_WAIT_OPEN_COMPLETE:
        /* Whoever has the file has waited already. */
        memset(data, 0, size);
        return 0;
    case NV_ESC_NUMA_INFO: {
        nv_ioctl_numa_info_t *info = data;

        if (rm_get_gpu_numa_info(NULL, file->device, info) != NV_OK)
            return -16; /* EBUSY */
        info->status = NV_IOCTL_NUMA_STATUS_DISABLED;
        info->use_auto_online = 0;
        info->memblock_size = memory_block;
        return 0;
    }
    default:
        return rm_ioctl(NULL, file->device, &file->core, number, data, size) == NV_OK ? 0 : -EINVAL;
    }
}

static long control(struct file *file, unsigned int request, unsigned long address)
{
    unsigned int number = NUMBER_OF(request), size = SIZE_OF(request);
    void *data;
    long result;

    if (!has_right_size(number, size))
        return -EINVAL;
    /* The real request is elsewhere, because it is too large for a number of Linux. */
    if (number == NV_ESC_IOCTL_XFER_CMD) {
        nv_ioctl_xfer_t real;

        if (kernel->read_program(&real, address, sizeof(real)))
            return -EFAULT;
        number = real.cmd;
        size = real.size;
        address = (unsigned long)NvP64_VALUE(real.ptr);
        if (size > NV_ABSOLUTE_MAX_IOCTL_SIZE || !has_right_size(number, size) || number == NV_ESC_IOCTL_XFER_CMD)
            return -EINVAL;
    }
    data = take_memory(size);
    if (!data)
        return -ENOMEM;
    result = -EFAULT;
    if (kernel->read_program(data, address, size) == 0) {
        result = answer(file, number, data, size);
        if (kernel->write_program(address, data, size))
            result = -EFAULT;
    }
    return_memory(data);
    return result;
}

long serve_program(struct call *call)
{
    long result = 0;

    switch (call->what) {
    case CALL_OPEN:
        result = open_file(call->number, (struct file **)&call->file);
        break;
    case CALL_CLOSE:
        leave(call->file);
        break;
    case CALL_CONTROL:
        result = control(call->file, call->number, call->argument);
        break;
    default:
        result = -EIO;
    }
    remove_unused();
    return result;
}
