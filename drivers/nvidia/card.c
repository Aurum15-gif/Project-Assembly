/*
 * The card: finding it, its registers, and the memory of devices in general. The computer
 * has at most one.
 */
#include "system.h"

#define NVIDIA 0x10DE
#define COMMAND 4
#define ANSWERS_TO_MEMORY 2
#define USES_MEMORY 4
#define PAGE 4096ul
/* A place on the bus can be 0, but a handle cannot. */
#define HANDLE (1ul << 32)

static nv_state_t state;
static int is_there;

nv_state_t *the_card(void)
{
    return is_there ? &state : NULL;
}

/* The card at a place on the bus. */
nv_state_t *NV_API_CALL nv_get_adapter_state(NvU32 domain, NvU8 bus, NvU8 slot)
{
    const nv_pci_info_t *place = &state.pci_info;

    return is_there && place->domain == domain && place->bus == bus && place->slot == slot ? &state : NULL;
}

/* Registers of PCI. */

void *NV_API_CALL os_pci_init_handle(NvU32 domain, NvU8 bus, NvU8 slot, NvU8 function, NvU16 *vendor, NvU16 *device)
{
    unsigned int place = bus << 16 | slot << 11 | function << 8, value;

    if (domain != 0 || kernel->read_config(place, 0, &value) || (value & 0xFFFF) == 0xFFFF)
        return NULL;
    if (vendor)
        *vendor = value;
    if (device)
        *device = value >> 16;
    return (void *)(HANDLE | place);
}

NV_STATUS NV_API_CALL os_pci_read_dword(void *handle, NvU32 offset, NvU32 *value)
{
    if (kernel->read_config((unsigned long)handle, offset, value) == 0)
        return NV_OK;
    *value = ~0u;
    return NV_ERR_NOT_SUPPORTED;
}

NV_STATUS NV_API_CALL os_pci_read_word(void *handle, NvU32 offset, NvU16 *value)
{
    NvU32 word;
    NV_STATUS status = os_pci_read_dword(handle, offset & ~3u, &word);

    *value = word >> (offset & 2) * 8;
    return status;
}

NV_STATUS NV_API_CALL os_pci_read_byte(void *handle, NvU32 offset, NvU8 *value)
{
    NvU32 word;
    NV_STATUS status = os_pci_read_dword(handle, offset & ~3u, &word);

    *value = word >> (offset & 3) * 8;
    return status;
}

NV_STATUS NV_API_CALL os_pci_write_dword(void *handle, NvU32 offset, NvU32 value)
{
    return kernel->write_config((unsigned long)handle, offset, value) ? NV_ERR_NOT_SUPPORTED : NV_OK;
}

/* The kernel writes only four bytes at once, which would also write to the other half. */
NV_STATUS NV_API_CALL os_pci_write_word(void *handle, NvU32 offset, NvU16 value)
{
    if (offset >= 256 || offset % 2)
        return NV_ERR_NOT_SUPPORTED;
    os_io_write_dword(0xCF8, 1u << 31 | (unsigned int)(unsigned long)handle | (offset & ~3u));
    os_io_write_word(0xCFC + (offset & 2), value);
    return NV_OK;
}

/* Memory of devices. */

static unsigned long pages_of(unsigned long start, unsigned long bytes)
{
    return (start % PAGE + bytes + PAGE - 1) / PAGE;
}

void *NV_API_CALL os_map_kernel_space(NvU64 start, NvU64 bytes, NvU32 mode)
{
    enum caching caching = mode == NV_MEMORY_CACHED ? CACHED : mode == NV_MEMORY_WRITECOMBINED ? WRITE_COMBINING : UNCACHED;
    char *pages = kernel->show_device(start - start % PAGE, pages_of(start, bytes), caching);

    return pages ? pages + start % PAGE : NULL;
}

void NV_API_CALL os_unmap_kernel_space(void *memory, NvU64 bytes)
{
    unsigned long start = (unsigned long)memory;

    kernel->return_pages((void *)(start - start % PAGE), pages_of(start, bytes));
}

/* The card reaches all memory of the target PC at its real addresses. */
NvBool NV_API_CALL nv_requires_dma_remap(nv_state_t *nv)
{
    return NV_FALSE;
}

void NV_API_CALL nv_set_dma_address_size(nv_state_t *nv, NvU32 bits)
{
    nv->dma_mask = (1ull << bits) - 1;
}

static void enable(unsigned int place, unsigned int what)
{
    unsigned int command = 0;

    kernel->read_config(place, COMMAND, &command);
    /* Zeroes in the upper half leave the status alone. */
    kernel->write_config(place, COMMAND, (command & 0xFFFF) | what);
}

/* Look for the card and get to know it, as nv-pci.c does on Linux. */
void find_card(void)
{
    struct card card;
    unsigned int line = 0;

    if (kernel->find_card(NVIDIA, &card))
        return;
    state.pci_info.bus = card.place >> 16;
    state.pci_info.slot = card.place >> 11 & 31;
    state.pci_info.function = card.place >> 8 & 7;
    state.pci_info.vendor_id = NVIDIA;
    state.pci_info.device_id = card.vendor_device >> 16;
    state.subsystem_vendor = card.subsystem;
    state.subsystem_id = card.subsystem >> 16;
    if (!rm_is_supported_pci_device(card.class_revision >> 24, card.class_revision >> 16, NVIDIA,
                                    state.pci_info.device_id, state.subsystem_vendor, state.subsystem_id, NV_TRUE))
        return;

    /* Its registers, its memory, and more registers. */
    for (int number = 0, next = 0; number < NVRM_PCICFG_NUM_BARS && next < NV_GPU_NUM_BARS; number++) {
        if (card.windows[number].start) {
            state.bars[next].offset = NVRM_PCICFG_BAR_OFFSET(number);
            state.bars[next].cpu_address = card.windows[number].start;
            state.bars[next++].size = card.windows[number].bytes;
        }
    }
    state.regs = &state.bars[NV_GPU_BAR_INDEX_REGS];
    state.fb = &state.bars[NV_GPU_BAR_INDEX_FB];
    if (!state.regs->size || !state.fb->size) {
        nv_printf(NV_DBG_ERRORS, "NVRM: the firmware gave the card no addresses\n");
        return;
    }
    kernel->read_config(card.place, 0x3C, &line);
    state.interrupt_line = line & 0xFF;
    state.handle = (void *)(HANDLE | card.place);
    state.os_state = &state;
    os_mem_copy(state.cached_gpu_info.vbios_version, "??.??.??.??.??", 15);
    enable(card.place, ANSWERS_TO_MEMORY);
    if (!rm_init_event_locks(NULL, &state) || rm_is_supported_device(NULL, &state) != NV_OK
        || !rm_init_private_state(NULL, &state))
        return;
    enable(card.place, USES_MEMORY);
    if (!listen_to_card(&state)) {
        nv_printf(NV_DBG_ERRORS, "NVRM: the card cannot ask for attention\n");
        return;
    }
    /* The last word says whether the slot can turn the power off. */
    rm_init_dynamic_power_management(NULL, &state, NV_FALSE);
    rm_set_rm_firmware_requested(NULL, &state);
    is_there = 1;
    nv_printf(NV_DBG_ERRORS, "NVRM: found card %04x:%04x at %02x:%02x.%x, registers at 0x%llx, %llu MB of its memory at 0x%llx\n",
              NVIDIA, state.pci_info.device_id, state.pci_info.bus, state.pci_info.slot, state.pci_info.function,
              state.regs->cpu_address, state.fb->size >> 20, state.fb->cpu_address);
}
