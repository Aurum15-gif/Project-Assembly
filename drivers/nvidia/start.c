/*
 * Starting the card, as nv.c does on Linux: its firmware, the picture that it already
 * shows, and what the core asks about the computer on the way.
 */
/* NVIDIA's header names the files with this. */
#define NV_FIRMWARE_FOR_NAME(name) "/lib/firmware/nvidia/" NV_VERSION_STRING "/" name ".bin"
#include "system.h"

#define EIO 5

/* Start the card, unless it runs already. It then runs until the computer is turned off. */
long start_card(void)
{
    nv_state_t *card = the_card();

    if (card->flags & NV_FLAG_INITIALIZED)
        return 0;
    if (rm_ref_dynamic_power(NULL, card, NV_DYNAMIC_PM_COARSE) != NV_OK)
        return -EIO;
    if (!rm_init_adapter(NULL, card)) {
        rm_unref_dynamic_power(NULL, card, NV_DYNAMIC_PM_COARSE);
        nv_printf(NV_DBG_ERRORS, "NVRM: the card did not start\n");
        return -EIO;
    }
    /* The core keeps what this finds. */
    rm_get_gpu_uuid_raw(NULL, card);
    card->flags |= NV_FLAG_INITIALIZED;
    rm_request_dnotifier_state(NULL, card);
    nv_printf(NV_DBG_ERRORS, "NVRM: the card has started\n");
    return 0;
}

/* The firmware. It is only needed until the card has it. */

const void *NV_API_CALL nv_get_firmware(nv_state_t *nv, nv_firmware_type_t type, nv_firmware_chip_family_t family,
                                        const void **bytes, NvU32 *size)
{
    const char *path = nv_firmware_for_chip_family(type, family);
    unsigned long length = 0;
    char *memory;
    long file = kernel->find_path(path, &length);

    if (file < 0 || length == 0 || length > ~0u) {
        nv_printf(NV_DBG_ERRORS, "NVRM: cannot open the firmware %s (%ld)\n", path, file);
        return NULL;
    }
    memory = take_memory(length);
    if (!memory)
        return NULL;
    if (kernel->read_file(file, memory, length) != 0) {
        nv_printf(NV_DBG_ERRORS, "NVRM: cannot read the firmware %s\n", path);
        return_memory(memory);
        return NULL;
    }
    *bytes = memory;
    *size = length;
    return memory;
}

void NV_API_CALL nv_put_firmware(const void *firmware)
{
    return_memory((void *)firmware);
}

/* The picture that the firmware of the computer has set up. The core leaves it alone. */

void NV_API_CALL nv_get_screen_info(nv_state_t *nv, NvU64 *address, NvU32 *width, NvU32 *height, NvU32 *depth,
                                    NvU32 *pitch, NvU64 *size)
{
    struct picture picture;

    kernel->find_picture(&picture);
    *address = *size = 0;
    *width = *height = *depth = *pitch = 0;
    /* Another card may show it. */
    if (picture.start < nv->fb->cpu_address || picture.start >= nv->fb->cpu_address + nv->fb->size)
        return;
    *address = picture.start;
    *width = picture.width;
    *height = picture.height;
    *depth = 32;
    *pitch = picture.pitch;
    *size = (NvU64)picture.pitch * picture.height;
}

/* The kernel draws only while the driver does not run. */
void NV_API_CALL os_disable_console_access(void) { }
void NV_API_CALL os_enable_console_access(void) { }

/* Its picture comes from UEFI and not from the old registers of VGA. */
NV_STATUS NV_API_CALL nv_set_primary_vga_status(nv_state_t *nv)
{
    nv->primary_vga = NV_FALSE;
    return NV_OK;
}

/* What the core asks about the computer. */

NvU32 NV_API_CALL nv_get_dev_minor(nv_state_t *nv) { return 0; }
NvBool NV_API_CALL os_pat_supported(void) { return NV_TRUE; }
NvU64 NV_API_CALL os_get_max_user_va(void) { return 1ull << 47; }
NvBool NV_API_CALL os_supports_kernel_suspend_notifiers(void) { return NV_FALSE; }
NvBool NV_API_CALL os_is_bif_reset_supported(void *handle) { return NV_FALSE; }
/* Exchanges of a word that nobody interrupts, by the card in memory of the computer. */
NV_STATUS NV_API_CALL os_enable_pci_req_atomics(void *handle, enum os_pci_req_atomics_type type) { return NV_ERR_NOT_SUPPORTED; }
/* Memory of the card that the computer uses as its own: only some servers have that. */
NV_STATUS NV_API_CALL nv_get_device_memory_config(nv_state_t *nv, NvU64 *a, NvU64 *b, NvU64 *c, NvU64 *d, NvU32 *width,
                                                  NvS32 *node) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_get_egm_info(nv_state_t *nv, NvU64 *start, NvU64 *size, NvS32 *node) { return NV_ERR_NOT_SUPPORTED; }
/* Work of the part for computing in shared memory, which the driver does not have. */
void NV_API_CALL nv_schedule_uvm_isr(nv_state_t *nv) { }
NV_STATUS NV_API_CALL nv_schedule_uvm_drain_p2p(NvU8 *id) { return NV_ERR_NOT_SUPPORTED; }
void NV_API_CALL nv_schedule_uvm_resume_p2p(NvU8 *id) { }
/* Numbers that NVIDIA's own processors translate addresses with. */
void NV_API_CALL nv_get_disp_smmu_stream_ids(nv_state_t *nv, NvU32 *display, NvU32 *other) { *display = *other = ~0u; }
/* Links to screens as devices of their own. */
void *NV_API_CALL nv_i2c_add_adapter(nv_state_t *nv, NvU32 port) { return NULL; }

/* Methods of the computer's firmware, which laptops need. */
void NV_API_CALL nv_acpi_methods_init(NvU32 *found) { *found = 0; }
void NV_API_CALL nv_acpi_methods_uninit(void) { }
NV_STATUS NV_API_CALL nv_acpi_get_powersource(NvU32 *is_plugged) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_acpi_d3cold_dsm_for_upstream_port(nv_state_t *nv, NvU8 *id, NvU32 revision, NvU32 function,
                                                           NvU32 *data) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_acpi_dsm_method(nv_state_t *nv, NvU8 *id, NvU32 revision, NvBool is_power, NvU32 function,
                                         void *given, NvU16 bytes, NvU32 *status, void *answer, NvU16 *size)
{
    return NV_ERR_NOT_SUPPORTED;
}

NV_STATUS NV_API_CALL nv_acpi_ddc_method(nv_state_t *nv, void *answer, NvU32 *size, NvBool is_long) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_acpi_dod_method(nv_state_t *nv, NvU32 *answer, NvU32 *size) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_acpi_mux_method(nv_state_t *nv, NvU32 *value, NvU32 id, const char *name) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_acpi_rom_method(nv_state_t *nv, NvU32 *given, NvU32 *answer) { return NV_ERR_NOT_SUPPORTED; }

/* The tables of ACPI, where the core would look for registers of PCI beyond 256. */
NV_STATUS NV_API_CALL os_get_acpi_rsdp_from_uefi(NvU32 *address)
{
    *address = 0;
    return NV_ERR_NOT_SUPPORTED;
}

/* A part of the old memory for BIOSes, which nobody else uses here. */
void NV_API_CALL nv_get_updated_emu_seg(NvU32 *start, NvU32 *end) { }
/* A place for the card's memory while the computer sleeps. */
NV_STATUS NV_API_CALL os_open_temporary_file(void **file) { return NV_ERR_NOT_SUPPORTED; }

/* The card is never turned off while the computer is on. */
NvBool NV_API_CALL nv_dynamic_power_available(nv_state_t *nv) { return NV_FALSE; }
void NV_API_CALL nv_allow_runtime_suspend(nv_state_t *nv) { }
NV_STATUS NV_API_CALL nv_indicate_idle(nv_state_t *nv) { return NV_ERR_NOT_SUPPORTED; }
NV_STATUS NV_API_CALL nv_indicate_not_idle(nv_state_t *nv) { return NV_ERR_NOT_SUPPORTED; }
void NV_API_CALL nv_audio_dynamic_power(nv_state_t *nv) { }

NV_STATUS NV_API_CALL os_get_version_info(os_version_info *version)
{
    /* Programs see the same with uname. */
    version->os_major_version = 6;
    version->os_minor_version = 1;
    version->os_build_number = 0;
    return NV_OK;
}

/* Ports, which the BIOS of a card uses. */

NvU8 NV_API_CALL os_io_read_byte(NvU32 port)
{
    NvU8 value;

    asm volatile("inb %w1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

NvU16 NV_API_CALL os_io_read_word(NvU32 port)
{
    NvU16 value;

    asm volatile("inw %w1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

NvU32 NV_API_CALL os_io_read_dword(NvU32 port)
{
    NvU32 value;

    asm volatile("inl %w1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

void NV_API_CALL os_io_write_byte(NvU32 port, NvU8 value)
{
    asm volatile("outb %0, %w1" : : "a"(value), "Nd"(port));
}

void NV_API_CALL os_io_write_word(NvU32 port, NvU16 value)
{
    asm volatile("outw %0, %w1" : : "a"(value), "Nd"(port));
}

void NV_API_CALL os_io_write_dword(NvU32 port, NvU32 value)
{
    asm volatile("outl %0, %w1" : : "a"(value), "Nd"(port));
}
