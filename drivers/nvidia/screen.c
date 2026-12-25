/*
 * The part of NVIDIA's driver that shows pictures on monitors (nvidia-modeset, which it calls
 * NVKMS), and what it expects from an operating system. Its names come from
 * nvidia-modeset-os-interface.h. Programs reach it through /dev/nvidia-modeset.
 */
#include "system.h"
#include "nvidia-modeset-os-interface.h"
#include "nvkms-ioctl.h"
#include "nv-gpu-info.h"
#include "nv-kernel-rmapi-ops.h"

#define EPERM 1
#define EFAULT 14
#define ENOTTY 25

/* Its longest wait, which Linux has too. */
#define MOST_MICROSECONDS 4095000ul

/* NVIDIA's settings, with the values that they have on Linux. */

NvBool nvkms_test_fail_alloc_core_channel(enum FailAllocCoreChannelMethod method) { return NV_FALSE; }
NvBool nvkms_conceal_vrr_caps(void) { return NV_FALSE; }
NvBool nvkms_output_rounding_fix(void) { return NV_TRUE; }
NvBool nvkms_disable_hdmi_frl(void) { return NV_FALSE; }
NvBool nvkms_disable_vrr_memclk_switch(void) { return NV_FALSE; }
NvBool nvkms_hdmi_deepcolor(void) { return NV_TRUE; }
NvBool nvkms_opportunistic_display_sync(void) { return NV_TRUE; }
enum NvKmsDebugForceColorSpace nvkms_debug_force_color_space(void) { return NVKMS_DEBUG_FORCE_COLOR_SPACE_NONE; }
NvBool nvkms_enable_overlay_layers(void) { return NV_TRUE; }
NvBool nvkms_debug_logging(void) { return NV_FALSE; }
NvBool nvkms_allow_write_combining(void) { return NV_TRUE; }

/* Counters in some of NVIDIA's own computers. */
NvBool nvkms_kernel_supports_syncpts(void) { return NV_FALSE; }
NvBool nvkms_syncpt_op(enum NvKmsSyncPtOp op, NvKmsSyncPtOpParams *params) { return NV_FALSE; }

/* Only the screens of laptops let the computer set their light. */
struct nvkms_backlight_device *nvkms_register_backlight(NvU32 card, NvU32 display, void *it, NvU32 brightness) { return NULL; }
void nvkms_unregister_backlight(struct nvkms_backlight_device *device) { }

/* Memory and text. */

void *nvkms_memset(void *to, NvU8 value, size_t count) { return memset(to, value, count); }
void *nvkms_memcpy(void *to, const void *from, size_t count) { return memcpy(to, from, count); }
void nvkms_free(void *memory, size_t bytes) { return_memory(memory); }

void *nvkms_alloc(size_t bytes, NvBool zero)
{
    void *memory = take_memory(bytes);

    if (memory && zero)
        memset(memory, 0, bytes);
    return memory;
}

void *nvkms_memmove(void *to, const void *from, size_t count)
{
    NvU8 *target = to;
    const NvU8 *source = from;

    if (target <= source || target >= source + count)
        return memcpy(to, from, count);
    while (count--)
        target[count] = source[count];
    return to;
}

int nvkms_memcmp(const void *one, const void *other, size_t count)
{
    return os_mem_cmp(one, other, count);
}

size_t nvkms_strlen(const char *text)
{
    size_t length = 0;

    while (text[length])
        length++;
    return length;
}

int nvkms_strcmp(const char *one, const char *other)
{
    for (; *one && *one == *other; one++, other++)
        ;
    return (unsigned char)*one - (unsigned char)*other;
}

int nvkms_vsnprintf(char *text, size_t room, const char *format, va_list values)
{
    return print_into(text, room, format, values);
}

int nvkms_snprintf(char *text, size_t room, const char *format, ...)
{
    va_list values;
    int length;

    va_start(values, format);
    length = print_into(text, room, format, values);
    va_end(values);
    return length;
}

void nvkms_log(const int level, const char *card, const char *message)
{
    say("nvidia-modeset: %s%s%s\n", level == NVKMS_LOG_LEVEL_ERROR ? "ERROR: " : level == NVKMS_LOG_LEVEL_WARN ? "WARNING: " : "",
        card, message);
}

int nvkms_copyin(void *to, NvU64 from, size_t count)
{
    return kernel->read_program(to, from, count) ? -EFAULT : 0;
}

int nvkms_copyout(NvU64 to, const void *from, size_t count)
{
    return kernel->write_program(to, from, count) ? -EFAULT : 0;
}

/* Time. */

NvU64 nvkms_get_usec(void) { return kernel->now() / 1000; }
void nvkms_yield(void) { os_schedule(); }

void nvkms_usleep(NvU64 microseconds)
{
    os_delay_us(microseconds < MOST_MICROSECONDS ? microseconds : MOST_MICROSECONDS);
}

/* The rest of the driver, which on Linux is a module of its own. */

void nvkms_call_rm(void *request) { rm_kernel_rmapi_op(NULL, request); }

NvU32 nvkms_enumerate_gpus(nv_gpu_info_t *cards)
{
    const nv_state_t *card = the_card();

    if (!card)
        return 0;
    memset(cards, 0, sizeof(*cards));
    cards->gpu_id = card->gpu_id;
    cards->pci_info.domain = card->pci_info.domain;
    cards->pci_info.bus = card->pci_info.bus;
    cards->pci_info.slot = card->pci_info.slot;
    cards->pci_info.function = card->pci_info.function;
    return 1;
}

NvBool nvkms_open_gpu(NvU32 card, NvBool is_aware)
{
    return the_card() && the_card()->gpu_id == card && start_card() == 0;
}

/* It runs until the computer is turned off. */
void nvkms_close_gpu(NvU32 card, NvBool is_aware) { }

/* Its device file. */

NvBool nvkms_fd_is_nvidia_chardev(int descriptor) { return kernel->find_file(descriptor) != NULL; }
void *nvkms_get_per_open_data(int descriptor) { return find_screen(descriptor); }

void nvkms_event_queue_changed(nvkms_per_open_handle_t *file, NvBool has_news)
{
    kernel->tell(file, has_news ? NEWS : NO_NEWS);
}

int start_screens(void) { return nvKmsModuleLoad(); }

void *open_screens(void *file)
{
    return nvKmsOpen(os_get_current_process(), NVKMS_CLIENT_USER_SPACE, file);
}

void close_screens(void *screens) { nvKmsClose(screens); }

long control_screens(void *screens, unsigned int request, unsigned long address)
{
    struct NvKmsIoctlParams real;

    if ((request & 0xFF) != NVKMS_IOCTL_CMD || (request >> 16 & 0x3FFF) != sizeof(real))
        return -ENOTTY;
    if (kernel->read_program(&real, address, sizeof(real)))
        return -EFAULT;
    return nvKmsIoctl(screens, real.cmd, real.address, real.size) ? 0 : -EPERM;
}
