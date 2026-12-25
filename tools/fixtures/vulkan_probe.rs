//! Let the graphics card fill a buffer and a picture with Vulkan, and check every pixel.
//! With `show`, show pictures on the monitor instead, without a desktop: colored bars in a
//! white frame, and a white square that moves.
//! The structures are those of vulkan_core.h.
use std::ffi::{c_char, c_int, c_void, CStr};
use std::mem::{size_of, transmute_copy, zeroed};
use std::ptr::{null, null_mut};
use std::time::Instant;

type Pointer = *const c_void;
/// Objects of Vulkan are pointers or numbers of the same size.
type Handle = u64;

extern "C" {
    fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

const SIDE: u32 = 1024;
const BYTES: u64 = SIDE as u64 * SIDE as u64 * 4;
const NUMBER: u32 = 0x1234_5678;
/// Red, green, blue and alpha as bytes 255, 0, 255, 255.
const COLOR: u32 = 0xFFFF_00FF;

#[repr(C)] struct InstanceInfo { kind: u32, next: Pointer, flags: u32, application: *const Application, layers: u32, layer_names: Pointer, extensions: u32, extension_names: Pointer }
#[repr(C)] struct Application { kind: u32, next: Pointer, name: Pointer, version: u32, engine: Pointer, engine_version: u32, api: u32 }
#[repr(C)] struct QueueInfo { kind: u32, next: Pointer, flags: u32, family: u32, count: u32, priorities: *const f32 }
#[repr(C)] struct DeviceInfo { kind: u32, next: Pointer, flags: u32, queues: u32, queue_infos: *const QueueInfo, layers: u32, layer_names: Pointer, extensions: u32, extension_names: Pointer, features: Pointer }
#[repr(C)] struct Properties { api: u32, driver: u32, vendor: u32, device: u32, kind: u32, name: [c_char; 256], rest: [u64; 128] }
#[repr(C)] #[derive(Clone, Copy)] struct Family { flags: u32, count: u32, time_bits: u32, granularity: [u32; 3] }
#[repr(C)] #[derive(Clone, Copy)] struct MemoryType { flags: u32, heap: u32 }
#[repr(C)] #[derive(Clone, Copy)] struct Heap { size: u64, flags: u32 }
#[repr(C)] struct MemoryProperties { types: u32, list: [MemoryType; 32], heaps: u32, heap_list: [Heap; 16] }
#[repr(C)] struct BufferInfo { kind: u32, next: Pointer, flags: u32, size: u64, usage: u32, sharing: u32, families: u32, list: Pointer }
#[repr(C)] struct ImageInfo { kind: u32, next: Pointer, flags: u32, dimensions: u32, format: u32, extent: [u32; 3], levels: u32, layers: u32, samples: u32, tiling: u32, usage: u32, sharing: u32, families: u32, list: Pointer, layout: u32 }
#[repr(C)] struct Requirements { size: u64, alignment: u64, types: u32 }
#[repr(C)] struct AllocateInfo { kind: u32, next: Pointer, size: u64, memory_type: u32 }
#[repr(C)] struct PoolInfo { kind: u32, next: Pointer, flags: u32, family: u32 }
#[repr(C)] struct CommandInfo { kind: u32, next: Pointer, pool: Handle, level: u32, count: u32 }
#[repr(C)] struct BeginInfo { kind: u32, next: Pointer, flags: u32, inheritance: Pointer }
#[repr(C)] struct Range { aspect: u32, level: u32, levels: u32, layer: u32, layers: u32 }
#[repr(C)] struct ImageBarrier { kind: u32, next: Pointer, from_access: u32, to_access: u32, old: u32, new: u32, from_family: u32, to_family: u32, image: Handle, range: Range }
#[repr(C)] struct MemoryBarrier { kind: u32, next: Pointer, from_access: u32, to_access: u32 }
#[repr(C)] struct Copy { offset: u64, row: u32, height: u32, aspect: u32, level: u32, layer: u32, layers: u32, place: [i32; 3], extent: [u32; 3] }
#[repr(C)] struct SubmitInfo { kind: u32, next: Pointer, waits: u32, wait_list: Pointer, stages: Pointer, commands: u32, list: *const Handle, signals: u32, signal_list: Pointer }
#[repr(C)] struct FenceInfo { kind: u32, next: Pointer, flags: u32 }

#[repr(C)] #[derive(Clone, Copy)] struct Display { object: Handle, name: *const c_char, millimeters: [u32; 2], pixels: [u32; 2], rest: [u32; 3] }
#[repr(C)] #[derive(Clone, Copy)] struct Mode { object: Handle, pixels: [u32; 2], millihertz: u32 }
#[repr(C)] struct DisplaySurfaceInfo { kind: u32, next: Pointer, flags: u32, mode: Handle, plane: u32, place: u32, transform: u32, alpha: f32, alpha_mode: u32, pixels: [u32; 2] }
#[repr(C)] struct Capabilities { least: u32, most: u32, current: [u32; 2], smallest: [u32; 2], largest: [u32; 2], layers: u32, transforms: u32, transform: u32, alpha: u32, usage: u32 }
#[repr(C)] #[derive(Clone, Copy)] struct Format { format: u32, colors: u32 }
#[repr(C)] struct SwapchainInfo { kind: u32, next: Pointer, flags: u32, surface: Handle, images: u32, format: u32, colors: u32, pixels: [u32; 2], layers: u32, usage: u32, sharing: u32, families: u32, list: Pointer, transform: u32, alpha: u32, mode: u32, clipped: u32, old: Handle }
#[repr(C)] struct PresentInfo { kind: u32, next: Pointer, waits: u32, wait_list: *const Handle, swapchains: u32, list: *const Handle, images: *const u32, results: Pointer }

const TRANSFER_SOURCE: u32 = 1;
const TRANSFER_TARGET: u32 = 2;
const TRANSFER_READ: u32 = 0x800;
const TRANSFER_WRITE: u32 = 0x1000;
const HOST_READ: u32 = 0x2000;
const STAGE_START: u32 = 1;
const STAGE_TRANSFER: u32 = 0x1000;
const STAGE_HOST: u32 = 0x4000;
const LAYOUT_SOURCE: u32 = 6;
const LAYOUT_TARGET: u32 = 7;
const LAYOUT_SHOWN: u32 = 1_000_001_002;
/// How long the pictures are shown.
const SECONDS: u32 = 15;
/// The side of the square.
const SQUARE: u32 = 200;

struct Library(*mut c_void);

impl Library {
    /// The function with this name, of which the caller knows the type.
    unsafe fn find<F>(&self, name: &CStr) -> F {
        let address = dlsym(self.0, name.as_ptr());
        assert!(!address.is_null(), "{name:?} is missing");
        transmute_copy(&address)
    }
}

/// Call a function that returns a result, and stop with its name if it fails.
macro_rules! need {
    ($library:ident, $name:literal, $($value:expr => $type:ty),*) => {{
        let function: unsafe extern "C" fn($($type),*) -> i32 = $library.find($name);
        let result = function($($value),*);
        if result != 0 {
            println!("{} failed: {result}", $name.to_str().unwrap());
            std::process::exit(1);
        }
    }};
}

macro_rules! call {
    ($library:ident, $name:literal, $($value:expr => $type:ty),*) => {{
        let function: unsafe extern "C" fn($($type),*) = $library.find($name);
        function($($value),*)
    }};
}

fn main() {
    // SAFETY: the types are those of the functions, and all pointers lead to live values.
    unsafe { run() }
}

unsafe fn run() {
    let vk = Library(dlopen(c"libvulkan.so.1".as_ptr(), 2));
    if vk.0.is_null() {
        println!("{:?}", CStr::from_ptr(dlerror()));
        std::process::exit(1);
    }
    let shows = std::env::args().nth(1).as_deref() == Some("show");
    let start = Instant::now();
    let application = Application { kind: 0, next: null(), name: null(), version: 0, engine: null(), engine_version: 0, api: 1 << 22 | 1 << 12 };
    let names = [c"VK_KHR_surface".as_ptr(), c"VK_KHR_display".as_ptr()];
    let info = InstanceInfo { kind: 1, next: null(), flags: 0, application: &application, layers: 0, layer_names: null(), extensions: if shows { 2 } else { 0 }, extension_names: names.as_ptr().cast() };
    let mut instance: Handle = 0;
    need!(vk, c"vkCreateInstance", &info => &InstanceInfo, null() => Pointer, &mut instance => &mut Handle);
    println!("Vulkan has started ({} ms)", start.elapsed().as_millis());

    let (mut count, mut card) = (1u32, 0);
    // 5 says that there are more cards than asked for.
    let list: unsafe extern "C" fn(Handle, *mut u32, *mut Handle) -> i32 = vk.find(c"vkEnumeratePhysicalDevices");
    let result = list(instance, &mut count, &mut card);
    if count == 0 || !matches!(result, 0 | 5) {
        println!("no card: {result}");
        std::process::exit(1);
    }
    let mut properties: Properties = zeroed();
    call!(vk, c"vkGetPhysicalDeviceProperties", card => Handle, &mut properties => &mut Properties);
    println!("card: {}, Vulkan {}.{}", CStr::from_ptr(properties.name.as_ptr()).to_string_lossy(), properties.api >> 22 & 0x7F, properties.api >> 12 & 0x3FF);

    let mut families = [Family { flags: 0, count: 0, time_bits: 0, granularity: [0; 3] }; 16];
    let mut count = families.len() as u32;
    call!(vk, c"vkGetPhysicalDeviceQueueFamilyProperties", card => Handle, &mut count => &mut u32, families.as_mut_ptr() => *mut Family);
    let family = families[..count as usize].iter().position(|family| family.flags & 1 != 0).expect("no queue for graphics") as u32;
    let priority = 1f32;
    let queue_info = QueueInfo { kind: 2, next: null(), flags: 0, family, count: 1, priorities: &priority };
    let names = [c"VK_KHR_swapchain".as_ptr()];
    let info = DeviceInfo { kind: 3, next: null(), flags: 0, queues: 1, queue_infos: &queue_info, layers: 0, layer_names: null(), extensions: shows.into(), extension_names: names.as_ptr().cast(), features: null() };
    let (mut device, mut queue): (Handle, Handle) = (0, 0);
    need!(vk, c"vkCreateDevice", card => Handle, &info => &DeviceInfo, null() => Pointer, &mut device => &mut Handle);
    call!(vk, c"vkGetDeviceQueue", device => Handle, family => u32, 0 => u32, &mut queue => &mut Handle);
    println!("the card takes work ({} ms)", start.elapsed().as_millis());

    let mut memory: MemoryProperties = zeroed();
    call!(vk, c"vkGetPhysicalDeviceMemoryProperties", card => Handle, &mut memory => &mut MemoryProperties);
    let take = |needs: &Requirements, flags: u32| {
        let fits = |&number: &u32| needs.types >> number & 1 != 0 && memory.list[number as usize].flags & flags == flags;
        let memory_type = (0..memory.types).find(fits).expect("no such memory");
        let info = AllocateInfo { kind: 5, next: null(), size: needs.size, memory_type };
        let mut piece: Handle = 0;
        need!(vk, c"vkAllocateMemory", device => Handle, &info => &AllocateInfo, null() => Pointer, &mut piece => &mut Handle);
        piece
    };

    if shows {
        show(&vk, instance, card, device, queue, family, &take);
    }

    // A buffer that the computer sees: first the numbers, then a copy of the picture.
    let info = BufferInfo { kind: 12, next: null(), flags: 0, size: 2 * BYTES, usage: TRANSFER_TARGET, sharing: 0, families: 0, list: null() };
    let mut buffer: Handle = 0;
    need!(vk, c"vkCreateBuffer", device => Handle, &info => &BufferInfo, null() => Pointer, &mut buffer => &mut Handle);
    let mut needs: Requirements = zeroed();
    call!(vk, c"vkGetBufferMemoryRequirements", device => Handle, buffer => Handle, &mut needs => &mut Requirements);
    // The computer can map it and sees changes at once.
    let shared = take(&needs, 2 | 4);
    need!(vk, c"vkBindBufferMemory", device => Handle, buffer => Handle, shared => Handle, 0 => u64);
    let mut view: *mut u32 = null_mut();
    need!(vk, c"vkMapMemory", device => Handle, shared => Handle, 0 => u64, 2 * BYTES => u64, 0 => u32, &mut view => &mut *mut u32);
    let pixels = (BYTES / 4) as usize;
    view.write_bytes(0, 2 * pixels);

    // A picture in the card's own memory, 8 bits for each color, in the card's own order.
    let usage = TRANSFER_SOURCE | TRANSFER_TARGET;
    let info = ImageInfo { kind: 14, next: null(), flags: 0, dimensions: 1, format: 37, extent: [SIDE, SIDE, 1], levels: 1, layers: 1, samples: 1, tiling: 0, usage, sharing: 0, families: 0, list: null(), layout: 0 };
    let mut image: Handle = 0;
    need!(vk, c"vkCreateImage", device => Handle, &info => &ImageInfo, null() => Pointer, &mut image => &mut Handle);
    call!(vk, c"vkGetImageMemoryRequirements", device => Handle, image => Handle, &mut needs => &mut Requirements);
    let own = take(&needs, 1);
    need!(vk, c"vkBindImageMemory", device => Handle, image => Handle, own => Handle, 0 => u64);
    println!("memory is ready ({} ms)", start.elapsed().as_millis());

    let info = PoolInfo { kind: 39, next: null(), flags: 0, family };
    let (mut pool, mut commands, mut fence): (Handle, Handle, Handle) = (0, 0, 0);
    need!(vk, c"vkCreateCommandPool", device => Handle, &info => &PoolInfo, null() => Pointer, &mut pool => &mut Handle);
    let info = CommandInfo { kind: 40, next: null(), pool, level: 0, count: 1 };
    need!(vk, c"vkAllocateCommandBuffers", device => Handle, &info => &CommandInfo, &mut commands => &mut Handle);
    let info = BeginInfo { kind: 42, next: null(), flags: 0, inheritance: null() };
    need!(vk, c"vkBeginCommandBuffer", commands => Handle, &info => &BeginInfo);
    call!(vk, c"vkCmdFillBuffer", commands => Handle, buffer => Handle, 0 => u64, BYTES => u64, NUMBER => u32);
    let turn = |from_access, to_access, old, new, from_stage: u32| {
        let range = Range { aspect: 1, level: 0, levels: 1, layer: 0, layers: 1 };
        let barrier = ImageBarrier { kind: 45, next: null(), from_access, to_access, old, new, from_family: !0, to_family: !0, image, range };
        call!(vk, c"vkCmdPipelineBarrier", commands => Handle, from_stage => u32, STAGE_TRANSFER => u32, 0 => u32,
            0 => u32, null() => Pointer, 0 => u32, null() => Pointer, 1 => u32, &barrier => &ImageBarrier);
    };
    turn(0, TRANSFER_WRITE, 0, LAYOUT_TARGET, STAGE_START);
    let range = Range { aspect: 1, level: 0, levels: 1, layer: 0, layers: 1 };
    let color = [1f32, 0.0, 1.0, 1.0];
    call!(vk, c"vkCmdClearColorImage", commands => Handle, image => Handle, LAYOUT_TARGET => u32, &color => &[f32; 4], 1 => u32, &range => &Range);
    turn(TRANSFER_WRITE, TRANSFER_READ, LAYOUT_TARGET, LAYOUT_SOURCE, STAGE_TRANSFER);
    let copy = Copy { offset: BYTES, row: 0, height: 0, aspect: 1, level: 0, layer: 0, layers: 1, place: [0; 3], extent: [SIDE, SIDE, 1] };
    call!(vk, c"vkCmdCopyImageToBuffer", commands => Handle, image => Handle, LAYOUT_SOURCE => u32, buffer => Handle, 1 => u32, &copy => &Copy);
    let barrier = MemoryBarrier { kind: 46, next: null(), from_access: TRANSFER_WRITE, to_access: HOST_READ };
    call!(vk, c"vkCmdPipelineBarrier", commands => Handle, STAGE_TRANSFER => u32, STAGE_HOST => u32, 0 => u32,
        1 => u32, &barrier => &MemoryBarrier, 0 => u32, null() => Pointer, 0 => u32, null() => Pointer);
    need!(vk, c"vkEndCommandBuffer", commands => Handle);

    let info = FenceInfo { kind: 8, next: null(), flags: 0 };
    need!(vk, c"vkCreateFence", device => Handle, &info => &FenceInfo, null() => Pointer, &mut fence => &mut Handle);
    let info = SubmitInfo { kind: 4, next: null(), waits: 0, wait_list: null(), stages: null(), commands: 1, list: &commands, signals: 0, signal_list: null() };
    let work = Instant::now();
    need!(vk, c"vkQueueSubmit", queue => Handle, 1 => u32, &info => &SubmitInfo, fence => Handle);
    println!("the card has got its work");
    need!(vk, c"vkWaitForFences", device => Handle, 1 => u32, &fence => &Handle, 1 => u32, 10_000_000_000 => u64);
    println!("the card says it is done ({} us)", work.elapsed().as_micros());

    let mut is_right = true;
    for (what, from, expected) in [("numbers", 0, NUMBER), ("pixels", pixels, COLOR)] {
        let wrong = (from..from + pixels).filter(|&place| view.add(place).read_volatile() != expected).count();
        println!("{what}: {} right, {wrong} wrong, the first is {:08x}", pixels - wrong, view.add(from).read_volatile());
        is_right &= wrong == 0;
    }
    // The driver has to clean up after a program that just ends.
    const { assert!(size_of::<MemoryProperties>() == 520 && size_of::<Properties>() >= 824) };
    println!("{}", if is_right { "THE CARD HAS DRAWN A PICTURE" } else { "the picture is wrong" });
    std::process::exit(!is_right as i32);
}

/// Ask for a list, whose length comes from a first call.
macro_rules! list {
    ($library:ident, $name:literal, $card:expr, $empty:expr $(, $value:expr => $type:ty)*) => {{
        let mut count = 0u32;
        need!($library, $name, $card => Handle, $($value => $type,)* &mut count => &mut u32, null_mut() => Pointer);
        let mut list = vec![$empty; count as usize];
        need!($library, $name, $card => Handle, $($value => $type,)* &mut count => &mut u32, list.as_mut_ptr().cast() => Pointer);
        list
    }};
}

/// The color of a place in the picture, with blue in the lowest byte.
fn color(x: u32, y: u32, [width, height]: [u32; 2]) -> u32 {
    const BARS: [u32; 8] = [0xFFFFFF, 0xFFFF00, 0x00FFFF, 0x00FF00, 0xFF00FF, 0xFF0000, 0x0000FF, 0x202020];
    if x < 4 || y < 4 || x >= width - 4 || y >= height - 4 {
        return 0xFFFF_FFFF;
    }
    0xFF00_0000 | BARS[(x * 8 / width) as usize]
}

unsafe fn show(vk: &Library, instance: Handle, card: Handle, device: Handle, queue: Handle, family: u32, take: &dyn Fn(&Requirements, u32) -> Handle) -> ! {
    let start = Instant::now();
    let displays = list!(vk, c"vkGetPhysicalDeviceDisplayPropertiesKHR", card, zeroed::<Display>());
    for display in &displays {
        let name = if display.name.is_null() { c"?" } else { CStr::from_ptr(display.name) };
        println!("monitor: {}, {} x {}", name.to_string_lossy(), display.pixels[0], display.pixels[1]);
    }
    let Some(display) = displays.first() else {
        println!("the card finds no monitor");
        std::process::exit(1);
    };
    let modes = list!(vk, c"vkGetDisplayModePropertiesKHR", card, zeroed::<Mode>(), display.object => Handle);
    let mode = modes.iter().max_by_key(|mode| (mode.pixels == display.pixels, mode.pixels[0] * mode.pixels[1], mode.millihertz)).expect("no mode");
    let size = mode.pixels;
    println!("mode: {} x {} with {:.3} Hz, the best of {} ({} ms)", size[0], size[1], f64::from(mode.millihertz) / 1000.0, modes.len(), start.elapsed().as_millis());

    let planes = list!(vk, c"vkGetPhysicalDeviceDisplayPlanePropertiesKHR", card, (0u64, 0u64));
    let plane = (0..planes.len() as u32).find(|&plane| {
        list!(vk, c"vkGetDisplayPlaneSupportedDisplaysKHR", card, 0u64, plane => u32).contains(&display.object)
    }).expect("no layer for this monitor");
    let info = DisplaySurfaceInfo { kind: 1_000_002_001, next: null(), flags: 0, mode: mode.object, plane, place: 0, transform: 1, alpha: 1.0, alpha_mode: 1, pixels: size };
    let mut surface: Handle = 0;
    need!(vk, c"vkCreateDisplayPlaneSurfaceKHR", instance => Handle, &info => &DisplaySurfaceInfo, null() => Pointer, &mut surface => &mut Handle);
    let mut may_show = 0;
    need!(vk, c"vkGetPhysicalDeviceSurfaceSupportKHR", card => Handle, family => u32, surface => Handle, &mut may_show => &mut u32);
    assert!(may_show != 0, "this queue cannot show pictures");
    let mut can: Capabilities = zeroed();
    need!(vk, c"vkGetPhysicalDeviceSurfaceCapabilitiesKHR", card => Handle, surface => Handle, &mut can => &mut Capabilities);
    let formats = list!(vk, c"vkGetPhysicalDeviceSurfaceFormatsKHR", card, zeroed::<Format>(), surface => Handle);
    // Blue, green, red and alpha with 8 bits each.
    let format = formats.iter().find(|format| format.format == 44).expect("not the usual colors");
    let most = if can.most == 0 { u32::MAX } else { can.most };
    let info = SwapchainInfo {
        kind: 1_000_001_000, next: null(), flags: 0, surface, images: 3.clamp(can.least, most), format: format.format, colors: format.colors, pixels: size,
        layers: 1, usage: TRANSFER_TARGET, sharing: 0, families: 0, list: null(), transform: 1, alpha: 1, mode: 2, clipped: 1, old: 0,
    };
    let mut swapchain: Handle = 0;
    need!(vk, c"vkCreateSwapchainKHR", device => Handle, &info => &SwapchainInfo, null() => Pointer, &mut swapchain => &mut Handle);
    let images = list!(vk, c"vkGetSwapchainImagesKHR", device, 0u64, swapchain => Handle);
    println!("{} pictures are ready ({} ms)", images.len(), start.elapsed().as_millis());

    // The bars, and after them the square.
    let bytes = u64::from(size[0]) * u64::from(size[1]) * 4;
    let info = BufferInfo { kind: 12, next: null(), flags: 0, size: bytes + u64::from(SQUARE * SQUARE * 4), usage: TRANSFER_SOURCE, sharing: 0, families: 0, list: null() };
    let (mut buffer, mut needs): (Handle, Requirements) = (0, zeroed());
    need!(vk, c"vkCreateBuffer", device => Handle, &info => &BufferInfo, null() => Pointer, &mut buffer => &mut Handle);
    call!(vk, c"vkGetBufferMemoryRequirements", device => Handle, buffer => Handle, &mut needs => &mut Requirements);
    let shared = take(&needs, 2 | 4);
    need!(vk, c"vkBindBufferMemory", device => Handle, buffer => Handle, shared => Handle, 0 => u64);
    let mut view: *mut u32 = null_mut();
    need!(vk, c"vkMapMemory", device => Handle, shared => Handle, 0 => u64, info.size => u64, 0 => u32, &mut view => &mut *mut u32);
    for place in 0..size[0] * size[1] {
        view.add(place as usize).write(color(place % size[0], place / size[0], size));
    }
    for place in 0..SQUARE * SQUARE {
        view.add((bytes / 4) as usize + place as usize).write(0xFFFF_FFFF);
    }

    // Commands can be written again for each picture.
    let info = PoolInfo { kind: 39, next: null(), flags: 2, family };
    let (mut pool, mut commands, mut fence, mut drawn): (Handle, Handle, Handle, Handle) = (0, 0, 0, 0);
    need!(vk, c"vkCreateCommandPool", device => Handle, &info => &PoolInfo, null() => Pointer, &mut pool => &mut Handle);
    let info = CommandInfo { kind: 40, next: null(), pool, level: 0, count: 1 };
    need!(vk, c"vkAllocateCommandBuffers", device => Handle, &info => &CommandInfo, &mut commands => &mut Handle);
    let info = FenceInfo { kind: 8, next: null(), flags: 0 };
    need!(vk, c"vkCreateFence", device => Handle, &info => &FenceInfo, null() => Pointer, &mut fence => &mut Handle);
    let info = FenceInfo { kind: 9, next: null(), flags: 0 };
    need!(vk, c"vkCreateSemaphore", device => Handle, &info => &FenceInfo, null() => Pointer, &mut drawn => &mut Handle);

    let (mut shown, mut first, mut last, mut longest) = (0u32, Instant::now(), Instant::now(), 0);
    while shown == 0 || first.elapsed().as_secs() < u64::from(SECONDS) {
        let mut index = 0u32;
        need!(vk, c"vkAcquireNextImageKHR", device => Handle, swapchain => Handle, 5_000_000_000 => u64, 0 => Handle, fence => Handle, &mut index => &mut u32);
        need!(vk, c"vkWaitForFences", device => Handle, 1 => u32, &fence => &Handle, 1 => u32, 5_000_000_000 => u64);
        need!(vk, c"vkResetFences", device => Handle, 1 => u32, &fence => &Handle);
        let image = images[index as usize];
        let info = BeginInfo { kind: 42, next: null(), flags: 1, inheritance: null() };
        need!(vk, c"vkBeginCommandBuffer", commands => Handle, &info => &BeginInfo);
        let turn = |from_access, to_access, old, new| {
            let range = Range { aspect: 1, level: 0, levels: 1, layer: 0, layers: 1 };
            let barrier = ImageBarrier { kind: 45, next: null(), from_access, to_access, old, new, from_family: !0, to_family: !0, image, range };
            call!(vk, c"vkCmdPipelineBarrier", commands => Handle, STAGE_TRANSFER => u32, STAGE_TRANSFER => u32, 0 => u32,
                0 => u32, null() => Pointer, 0 => u32, null() => Pointer, 1 => u32, &barrier => &ImageBarrier);
        };
        let copy = |offset, place: [u32; 2], [width, height]: [u32; 2]| {
            let copy = Copy { offset, row: 0, height: 0, aspect: 1, level: 0, layer: 0, layers: 1, place: [place[0] as i32, place[1] as i32, 0], extent: [width, height, 1] };
            call!(vk, c"vkCmdCopyBufferToImage", commands => Handle, buffer => Handle, image => Handle, LAYOUT_TARGET => u32, 1 => u32, &copy => &Copy);
        };
        turn(0, TRANSFER_WRITE, 0, LAYOUT_TARGET);
        copy(0, [0; 2], size);
        turn(TRANSFER_WRITE, TRANSFER_WRITE, LAYOUT_TARGET, LAYOUT_TARGET);
        copy(bytes, [shown * 8 % (size[0] - SQUARE), (size[1] - SQUARE) / 2], [SQUARE; 2]);
        turn(TRANSFER_WRITE, 0, LAYOUT_TARGET, LAYOUT_SHOWN);
        need!(vk, c"vkEndCommandBuffer", commands => Handle);
        let info = SubmitInfo { kind: 4, next: null(), waits: 0, wait_list: null(), stages: null(), commands: 1, list: &commands, signals: 1, signal_list: (&raw const drawn).cast() };
        need!(vk, c"vkQueueSubmit", queue => Handle, 1 => u32, &info => &SubmitInfo, 0 => Handle);
        let info = PresentInfo { kind: 1_000_001_001, next: null(), waits: 1, wait_list: &drawn, swapchains: 1, list: &swapchain, images: &index, results: null() };
        need!(vk, c"vkQueuePresentKHR", queue => Handle, &info => &PresentInfo);
        need!(vk, c"vkQueueWaitIdle", queue => Handle);
        // The first pictures wait for the monitor to change its mode.
        if shown == 10 {
            println!("the first 10 pictures took {} ms", first.elapsed().as_millis());
            first = Instant::now();
        } else if shown > 10 {
            longest = longest.max(last.elapsed().as_micros());
        }
        last = Instant::now();
        shown += 1;
    }
    let time = first.elapsed().as_micros() / u128::from(shown.saturating_sub(11).max(1));
    println!("{shown} pictures, one every {time} us, the longest took {longest} us");
    call!(vk, c"vkDestroySwapchainKHR", device => Handle, swapchain => Handle, null() => Pointer);
    call!(vk, c"vkDestroySurfaceKHR", instance => Handle, surface => Handle, null() => Pointer);
    println!("THE CARD HAS SHOWN ITS PICTURES");
    std::process::exit(0);
}
