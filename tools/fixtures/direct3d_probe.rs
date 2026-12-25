//! A small program for Windows that draws a turning triangle with Direct3D 11. The Debian
//! test runs it with Wine. It ends only if something fails, and its exit code says what.
#![no_std]
#![no_main]

use core::ffi::{c_char, c_void};
use core::ptr::{null, null_mut};

type Object = *mut c_void;

#[repr(C)]
struct WindowClass {
    size: u32,
    style: u32,
    procedure: unsafe extern "win64" fn(Object, u32, usize, isize) -> isize,
    extra: [i32; 2],
    instance: Object,
    icon: Object,
    cursor: Object,
    background: Object,
    menu: *const c_char,
    name: *const c_char,
    small_icon: Object,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Message {
    window: Object,
    message: u32,
    wide: usize,
    long: isize,
    time: u32,
    place: [i32; 2],
    private: u32,
}

/// `DXGI_SWAP_CHAIN_DESC`.
#[repr(C)]
struct SwapChain {
    size: [u32; 2],
    rate: [u32; 2],
    format: u32,
    order: u32,
    scaling: u32,
    samples: [u32; 2],
    usage: u32,
    count: u32,
    window: Object,
    windowed: i32,
    effect: u32,
    flags: u32,
}

/// `D3D11_BUFFER_DESC`.
#[repr(C)]
struct Buffer {
    size: u32,
    usage: u32,
    bind: u32,
    rest: [u32; 3],
}

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

const TEXTURE: Guid = Guid(0x6f15_aaf2, 0xd208, 0x4e89, [0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c]);
const WIDTH: u32 = 640;
const HEIGHT: u32 = 480;

extern "win64" {
    fn ExitProcess(code: u32) -> !;
    fn RegisterClassExA(class: *const WindowClass) -> u16;
    fn DefWindowProcA(window: Object, message: u32, wide: usize, long: isize) -> isize;
    fn CreateWindowExA(
        extended: u32, class: *const c_char, title: *const c_char, style: u32, x: i32, y: i32,
        width: i32, height: i32, parent: Object, menu: Object, instance: Object, data: Object,
    ) -> Object;
    fn PeekMessageA(message: *mut Message, window: Object, first: u32, last: u32, remove: u32) -> i32;
    fn DispatchMessageA(message: *const Message) -> isize;
    fn D3D11CreateDeviceAndSwapChain(
        adapter: Object, kind: u32, software: Object, flags: u32, levels: *const u32, count: u32,
        version: u32, chain: *const SwapChain, out_chain: *mut Object, device: *mut Object,
        level: *mut u32, context: *mut Object,
    ) -> i32;
    fn D3DCompile(
        text: *const u8, length: usize, name: *const c_char, defines: Object, include: Object,
        entry: *const c_char, target: *const c_char, flags: u32, more: u32, code: *mut Object,
        errors: *mut Object,
    ) -> i32;
}

/// The older Wine of the test knows only a part of the language, so the program turns the
/// corners itself.
const SHADERS: &[u8] = b"
void corner(float4 place : POSITION, float4 color : COLOR,
            out float4 out_place : SV_Position, out float4 out_color : COLOR) {
    out_place = place;
    out_color = color;
}
float4 pixel(float4 place : SV_Position, float4 color : COLOR) : SV_Target { return color; }
";

/// `D3D11_INPUT_ELEMENT_DESC`.
#[repr(C)]
struct Element {
    name: *const c_char,
    index: u32,
    format: u32,
    slot: u32,
    offset: u32,
    class: u32,
    step: u32,
}

/// The place and the color of a corner.
type Corner = [[f32; 4]; 2];

/// Call a method of a COM object by its place in the table.
macro_rules! method {
    ($object:expr, $place:expr, fn($($kind:ty),*) $(-> $result:ty)?, $($value:expr),*) => {{
        let object: Object = $object;
        let table = *(object as *const *const *const c_void);
        let call: unsafe extern "win64" fn(Object $(, $kind)*) $(-> $result)? = core::mem::transmute(*table.add($place));
        call(object $(, $value)*)
    }};
}

unsafe fn require(result: i32, code: u32) {
    if result < 0 {
        ExitProcess(code);
    }
}

/// Compile one of the shaders. Returns its code and the length of it.
unsafe fn compile(entry: &core::ffi::CStr, target: &core::ffi::CStr, code: u32) -> (*const c_void, usize) {
    let (mut blob, mut errors) = (null_mut(), null_mut());
    require(D3DCompile(SHADERS.as_ptr(), SHADERS.len(), null(), null_mut(), null_mut(), entry.as_ptr(), target.as_ptr(),
        0, 0, &mut blob, &mut errors), code);
    (method!(blob, 3, fn() -> *const c_void,), method!(blob, 4, fn() -> usize,))
}

#[no_mangle]
unsafe extern "win64" fn start() -> ! {
    let name = c"triangle".as_ptr();
    let class = WindowClass {
        size: size_of::<WindowClass>() as u32, style: 0, procedure: DefWindowProcA, extra: [0; 2], instance: null_mut(),
        icon: null_mut(), cursor: null_mut(), background: null_mut(), menu: null(), name, small_icon: null_mut(),
    };
    if RegisterClassExA(&class) == 0 {
        ExitProcess(1);
    }
    const VISIBLE_WITH_FRAME: u32 = 0x10CF_0000;
    let window = CreateWindowExA(0, name, name, VISIBLE_WITH_FRAME, 0, 0, WIDTH as i32, HEIGHT as i32,
        null_mut(), null_mut(), null_mut(), null_mut());
    if window.is_null() {
        ExitProcess(2);
    }
    const RGBA: u32 = 28;
    let wanted = SwapChain {
        size: [WIDTH, HEIGHT], rate: [60, 1], format: RGBA, order: 0, scaling: 0, samples: [1, 0], usage: 0x20,
        count: 1, window, windowed: 1, effect: 0, flags: 0,
    };
    let (mut chain, mut device, mut context, mut level) = (null_mut(), null_mut(), null_mut(), 0);
    require(D3D11CreateDeviceAndSwapChain(null_mut(), 1, null_mut(), 0, null(), 0, 7, &wanted, &mut chain, &mut device,
        &mut level, &mut context), 3);
    let (mut texture, mut target): (Object, Object) = (null_mut(), null_mut());
    require(method!(chain, 9, fn(u32, *const Guid, *mut Object) -> i32, 0, &TEXTURE, &mut texture), 4);
    require(method!(device, 9, fn(Object, Object, *mut Object) -> i32, texture, null_mut(), &mut target), 5);
    let (mut vertex, mut pixel): (Object, Object) = (null_mut(), null_mut());
    let (mut layout, mut corners): (Object, Object) = (null_mut(), null_mut());
    let (code, length) = compile(c"corner", c"vs_4_0", 6);
    require(method!(device, 12, fn(*const c_void, usize, Object, *mut Object) -> i32, code, length, null_mut(), &mut vertex), 7);
    const FOUR_FLOATS: u32 = 2;
    let element = |name: &core::ffi::CStr, offset| Element { name: name.as_ptr(), index: 0, format: FOUR_FLOATS, slot: 0, offset, class: 0, step: 0 };
    let elements = [element(c"POSITION", 0), element(c"COLOR", 16)];
    require(method!(device, 11, fn(*const Element, u32, *const c_void, usize, *mut Object) -> i32, elements.as_ptr(), 2, code,
        length, &mut layout), 12);
    let (code, length) = compile(c"pixel", c"ps_4_0", 8);
    require(method!(device, 15, fn(*const c_void, usize, Object, *mut Object) -> i32, code, length, null_mut(), &mut pixel), 9);
    // With red, green and blue corners the triangle has thousands of colors.
    let mut shape: [Corner; 3] = [
        [[0.0, 0.9, 0.0, 1.0], [1.0, 0.0, 0.0, 1.0]],
        [[0.7794, -0.45, 0.0, 1.0], [0.0, 1.0, 0.0, 1.0]],
        [[-0.7794, -0.45, 0.0, 1.0], [0.0, 0.0, 1.0, 1.0]],
    ];
    let buffer = Buffer { size: size_of_val(&shape) as u32, usage: 0, bind: 1, rest: [0; 3] };
    require(method!(device, 3, fn(*const Buffer, Object, *mut Object) -> i32, &buffer, null_mut(), &mut corners), 10);
    let port = [0.0f32, 0.0, WIDTH as f32, HEIGHT as f32, 0.0, 1.0];
    loop {
        let mut message = Message { window: null_mut(), message: 0, wide: 0, long: 0, time: 0, place: [0; 2], private: 0 };
        while PeekMessageA(&mut message, null_mut(), 0, 0, 1) != 0 {
            DispatchMessageA(&message);
        }
        // A hundredth of a radian in each picture.
        for [place, _] in &mut shape {
            let [x, y, ..] = *place;
            place[0] = 0.99995 * x + 0.0099998 * y;
            place[1] = 0.99995 * y - 0.0099998 * x;
        }
        method!(context, 48, fn(Object, u32, Object, *const Corner, u32, u32), corners, 0, null_mut(), shape.as_ptr(), 0, 0);
        method!(context, 50, fn(Object, *const f32), target, [0.1f32, 0.1, 0.1, 1.0].as_ptr());
        method!(context, 33, fn(u32, *const Object, Object), 1, &target, null_mut());
        method!(context, 44, fn(u32, *const f32), 1, port.as_ptr());
        const TRIANGLES: u32 = 4;
        method!(context, 24, fn(u32), TRIANGLES);
        method!(context, 17, fn(Object), layout);
        let (step, offset) = (size_of::<Corner>() as u32, 0u32);
        method!(context, 18, fn(u32, u32, *const Object, *const u32, *const u32), 0, 1, &corners, &step, &offset);
        method!(context, 11, fn(Object, Object, u32), vertex, null_mut(), 0);
        method!(context, 9, fn(Object, Object, u32), pixel, null_mut(), 0);
        method!(context, 13, fn(u32, u32), 3, 0);
        require(method!(chain, 8, fn(u32, u32) -> i32, 1, 0), 11);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: it has no conditions.
    unsafe { ExitProcess(99) }
}

/// The compiler wants this symbol wherever floating point is used.
#[no_mangle]
static _fltused: i32 = 0;
