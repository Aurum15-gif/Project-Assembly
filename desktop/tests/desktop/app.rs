//! An app that talks to the desktop over a real connection, in the same thread, so that nothing
//! has to wait: `Session::settle` lets both sides answer until neither has anything to say.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use desktop::Desktop;
use smithay::backend::allocator::Fourcc;
use smithay::backend::renderer::damage::OutputDamageTracker;
use smithay::backend::renderer::pixman::PixmanRenderer;
use smithay::backend::renderer::{Bind, ExportMem, Offscreen};
use smithay::reexports::pixman::Image;
use smithay::reexports::wayland_server::Display;
use smithay::utils::{Rectangle, Transform};
use wayland_client::protocol::{wl_buffer, wl_compositor, wl_keyboard, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum, delegate_noop};
use wayland_protocols::wp::pointer_constraints::zv1::client::{zwp_locked_pointer_v1, zwp_pointer_constraints_v1};
use wayland_protocols::wp::relative_pointer::zv1::client::{zwp_relative_pointer_manager_v1, zwp_relative_pointer_v1};
use wayland_protocols::xdg::decoration::zv1::client::{zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1};
use wayland_protocols::xdg::shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};

pub const SCREEN: (i32, i32) = (1920, 1080);
/// What an unmaximized window of the test chooses.
pub const SIZE: (i32, i32) = (640, 400);

/// What the app has heard.
#[derive(Default)]
pub struct App {
    globals: Vec<(u32, String)>,
    color: u32,
    /// The size that the desktop wants. Zero leaves it to the app.
    wanted: (i32, i32),
    pub size: (i32, i32),
    pub states: Vec<u32>,
    pub closing: bool,
    pub keys: Vec<(u32, bool)>,
    pub has_keys: bool,
    pub mouse: Option<(f64, f64)>,
    pub buttons: Vec<(u32, bool)>,
    pub movements: Vec<(f64, f64)>,
    pub held: bool,
    shm: Option<wl_shm::WlShm>,
    surface: Option<wl_surface::WlSurface>,
}

pub struct Window {
    connection: Connection,
    queue: EventQueue<App>,
    pub app: App,
    pub toplevel: xdg_toplevel::XdgToplevel,
    pointer: wl_pointer::WlPointer,
}

pub struct Session {
    display: Display<Desktop>,
    pub desktop: Desktop,
    pub windows: Vec<Window>,
    pub time: u64,
}

/// A place in memory that others can map.
fn memory(bytes: &[u8]) -> File {
    // SAFETY: the name ends with a zero, and the new descriptor belongs to nobody else.
    let mut file = unsafe { File::from_raw_fd(libc::memfd_create(c"picture".as_ptr(), libc::MFD_CLOEXEC)) };
    file.write_all(bytes).unwrap();
    file
}

/// A directory with the descriptions of apps, which is removed at the end.
pub struct Shared(pub PathBuf);

impl Shared {
    pub fn new(name: &str, apps: &[(&str, &str, &str)]) -> Shared {
        let path = std::env::temp_dir().join(format!("desktop-{name}-{}", std::process::id()));
        std::fs::create_dir_all(path.join("applications")).unwrap();
        for (id, name, command) in apps {
            std::fs::write(path.join(format!("applications/{id}.desktop")), format!("[Desktop Entry]\nName={name}\nExec={command}\n")).unwrap();
        }
        Shared(path)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The screen, as pixels.
pub fn picture(desktop: &mut Desktop) -> Vec<u32> {
    let mut renderer = PixmanRenderer::new().unwrap();
    let mut image: Image<'static, 'static> = renderer.create_buffer(Fourcc::Xrgb8888, SCREEN.into()).unwrap();
    let elements = desktop.elements(&mut renderer).unwrap();
    let mut target = renderer.bind(&mut image).unwrap();
    OutputDamageTracker::new(SCREEN, 1.0, Transform::Normal)
        .render_output(&mut renderer, &mut target, 0, &elements, ::desktop::background()).unwrap();
    let copy = renderer.copy_framebuffer(&target, Rectangle::from_size(SCREEN.into()), Fourcc::Xrgb8888).unwrap();
    let pixels = renderer.map_texture(&copy).unwrap();
    pixels.as_chunks().0.iter().map(|pixel| u32::from_le_bytes(*pixel) & 0xFF_FFFF).collect()
}

impl Session {
    pub fn new(shared: &Path) -> Session {
        let display = Display::new().unwrap();
        let mut desktop = Desktop::new(&display, SCREEN, 165_000, &[shared.into()], "none").unwrap();
        desktop.set_clock("14:05", "26 Dec 2026");
        Session { display, desktop, windows: Vec::new(), time: 1_000_000 }
    }

    /// Let everyone answer until all is said.
    pub fn settle(&mut self) {
        for _ in 0..8 {
            for window in &mut self.windows {
                window.connection.flush().unwrap();
            }
            self.display.dispatch_clients(&mut self.desktop).unwrap();
            self.desktop.flush();
            for window in &mut self.windows {
                if let Some(guard) = window.connection.prepare_read() {
                    // There may be nothing to read.
                    let _ = guard.read();
                }
                window.queue.dispatch_pending(&mut window.app).unwrap();
            }
        }
    }

    /// Open a window of an app with this name, and return its number.
    pub fn open(&mut self, name: &str, title: &str, color: u32) -> usize {
        let (ours, theirs) = UnixStream::pair().unwrap();
        self.desktop.connect(theirs).unwrap();
        let connection = Connection::from_socket(ours).unwrap();
        let mut queue = connection.new_event_queue();
        let handle = queue.handle();
        let registry = connection.display().get_registry(&handle, ());
        let mut app = App { color, ..App::default() };
        connection.flush().unwrap();
        self.display.dispatch_clients(&mut self.desktop).unwrap();
        self.desktop.flush();
        connection.prepare_read().unwrap().read().unwrap();
        queue.dispatch_pending(&mut app).unwrap();

        let shell: xdg_wm_base::XdgWmBase = app.bind(&registry, &handle, 3);
        let compositor: wl_compositor::WlCompositor = app.bind(&registry, &handle, 4);
        let seat: wl_seat::WlSeat = app.bind(&registry, &handle, 5);
        let frames: zxdg_decoration_manager_v1::ZxdgDecorationManagerV1 = app.bind(&registry, &handle, 1);
        let relative: zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1 = app.bind(&registry, &handle, 1);
        app.shm = Some(app.bind(&registry, &handle, 1));
        let surface = compositor.create_surface(&handle, ());
        let toplevel = shell.get_xdg_surface(&surface, &handle, ()).get_toplevel(&handle, ());
        toplevel.set_app_id(name.into());
        toplevel.set_title(title.into());
        frames.get_toplevel_decoration(&toplevel, &handle, ()).set_mode(zxdg_toplevel_decoration_v1::Mode::ServerSide);
        seat.get_keyboard(&handle, ());
        let pointer = seat.get_pointer(&handle, ());
        relative.get_relative_pointer(&pointer, &handle, ());
        surface.commit();
        app.surface = Some(surface);
        self.windows.push(Window { connection, queue, app, toplevel, pointer });
        self.settle();
        self.windows.len() - 1
    }

    /// Hold the mouse in place, as games do.
    pub fn hold_mouse(&mut self, window: usize) {
        let window = &mut self.windows[window];
        let handle = window.queue.handle();
        let registry = window.connection.display().get_registry(&handle, ());
        let constraints: zwp_pointer_constraints_v1::ZwpPointerConstraintsV1 = window.app.bind(&registry, &handle, 1);
        let surface = window.app.surface.as_ref().unwrap();
        constraints.lock_pointer(surface, &window.pointer, None, zwp_pointer_constraints_v1::Lifetime::Persistent, &handle, ());
        self.settle();
    }

    pub fn move_by(&mut self, x: f64, y: f64) {
        self.time += 1000;
        self.desktop.mouse_moved((x, y), self.time);
        self.settle();
    }

    /// Move the mouse to a place on the screen, by way of its corner.
    pub fn move_to(&mut self, x: i32, y: i32) {
        self.time += 1000;
        self.desktop.mouse_moved((-5000.0, -5000.0), self.time);
        self.move_by(x.into(), y.into());
    }

    pub fn button(&mut self, pressed: bool) {
        self.time += 1000;
        self.desktop.mouse_button(0x110, pressed, self.time);
        self.settle();
    }

    pub fn click(&mut self, x: i32, y: i32) {
        self.move_to(x, y);
        self.button(true);
        self.button(false);
    }

    /// Press these keys one after another, and let go of them in the other order.
    pub fn keys(&mut self, keys: &[u32]) {
        for (keys, pressed) in [(keys.to_vec(), true), (keys.iter().rev().copied().collect(), false)] {
            for key in keys {
                self.time += 1000;
                self.desktop.key(key, pressed, self.time);
            }
        }
        self.settle();
    }

    pub fn picture(&mut self) -> Vec<u32> {
        picture(&mut self.desktop)
    }

    pub fn pixel(&mut self, x: i32, y: i32) -> u32 {
        self.picture()[(y * SCREEN.0 + x) as usize]
    }
}

impl App {
    fn bind<I: Proxy + 'static>(&self, registry: &wl_registry::WlRegistry, handle: &QueueHandle<App>, version: u32) -> I
    where
        App: Dispatch<I, ()>,
    {
        let (name, _) = self.globals.iter().find(|(_, interface)| interface == I::interface().name).expect("the desktop offers this");
        registry.bind(*name, version, handle, ())
    }

    /// Fill the window with the app's color, in the size that is wanted.
    fn draw(&mut self, handle: &QueueHandle<App>) {
        self.size = if self.wanted.0 > 0 { self.wanted } else { SIZE };
        let (width, height) = self.size;
        let bytes: Vec<u8> = std::iter::repeat_n((0xFF00_0000 | self.color).to_le_bytes(), (width * height) as usize).flatten().collect();
        let file = memory(&bytes);
        let pool = self.shm.as_ref().unwrap().create_pool(file.as_fd(), bytes.len() as i32, handle, ());
        let buffer = pool.create_buffer(0, width, height, width * 4, wl_shm::Format::Argb8888, handle, ());
        let surface = self.surface.as_ref().unwrap();
        surface.attach(Some(&buffer), 0, 0);
        surface.damage_buffer(0, 0, width, height);
        surface.commit();
    }
}

impl Dispatch<wl_registry::WlRegistry, ()> for App {
    fn event(app: &mut App, _: &wl_registry::WlRegistry, event: wl_registry::Event, _: &(), _: &Connection, _: &QueueHandle<App>) {
        if let wl_registry::Event::Global { name, interface, .. } = event {
            app.globals.push((name, interface));
        }
    }
}

impl Dispatch<xdg_surface::XdgSurface, ()> for App {
    fn event(app: &mut App, surface: &xdg_surface::XdgSurface, event: xdg_surface::Event, _: &(), _: &Connection, handle: &QueueHandle<App>) {
        if let xdg_surface::Event::Configure { serial } = event {
            surface.ack_configure(serial);
            app.draw(handle);
        }
    }
}

impl Dispatch<xdg_toplevel::XdgToplevel, ()> for App {
    fn event(app: &mut App, _: &xdg_toplevel::XdgToplevel, event: xdg_toplevel::Event, _: &(), _: &Connection, _: &QueueHandle<App>) {
        match event {
            xdg_toplevel::Event::Configure { width, height, states } => {
                app.wanted = (width, height);
                app.states = states.as_chunks().0.iter().map(|state| u32::from_ne_bytes(*state)).collect();
            }
            xdg_toplevel::Event::Close => app.closing = true,
            _ => {}
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for App {
    fn event(app: &mut App, _: &wl_keyboard::WlKeyboard, event: wl_keyboard::Event, _: &(), _: &Connection, _: &QueueHandle<App>) {
        match event {
            wl_keyboard::Event::Enter { .. } => app.has_keys = true,
            wl_keyboard::Event::Leave { .. } => app.has_keys = false,
            wl_keyboard::Event::Key { key, state, .. } => app.keys.push((key, state == WEnum::Value(wl_keyboard::KeyState::Pressed))),
            _ => {}
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for App {
    fn event(app: &mut App, _: &wl_pointer::WlPointer, event: wl_pointer::Event, _: &(), _: &Connection, _: &QueueHandle<App>) {
        match event {
            wl_pointer::Event::Enter { surface_x, surface_y, .. } | wl_pointer::Event::Motion { surface_x, surface_y, .. } => {
                app.mouse = Some((surface_x, surface_y));
            }
            wl_pointer::Event::Leave { .. } => app.mouse = None,
            wl_pointer::Event::Button { button, state, .. } => app.buttons.push((button, state == WEnum::Value(wl_pointer::ButtonState::Pressed))),
            _ => {}
        }
    }
}

impl Dispatch<zwp_relative_pointer_v1::ZwpRelativePointerV1, ()> for App {
    fn event(app: &mut App, _: &zwp_relative_pointer_v1::ZwpRelativePointerV1, event: zwp_relative_pointer_v1::Event, _: &(), _: &Connection, _: &QueueHandle<App>) {
        if let zwp_relative_pointer_v1::Event::RelativeMotion { dx_unaccel, dy_unaccel, .. } = event {
            app.movements.push((dx_unaccel, dy_unaccel));
        }
    }
}

impl Dispatch<zwp_locked_pointer_v1::ZwpLockedPointerV1, ()> for App {
    fn event(app: &mut App, _: &zwp_locked_pointer_v1::ZwpLockedPointerV1, event: zwp_locked_pointer_v1::Event, _: &(), _: &Connection, _: &QueueHandle<App>) {
        app.held = matches!(event, zwp_locked_pointer_v1::Event::Locked);
    }
}

delegate_noop!(App: ignore xdg_wm_base::XdgWmBase);
delegate_noop!(App: ignore wl_shm::WlShm);
delegate_noop!(App: ignore wl_seat::WlSeat);
delegate_noop!(App: ignore wl_surface::WlSurface);
delegate_noop!(App: ignore wl_buffer::WlBuffer);
delegate_noop!(App: ignore zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1);
delegate_noop!(App: wl_compositor::WlCompositor);
delegate_noop!(App: wl_shm_pool::WlShmPool);
delegate_noop!(App: zxdg_decoration_manager_v1::ZxdgDecorationManagerV1);
delegate_noop!(App: zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1);
delegate_noop!(App: zwp_pointer_constraints_v1::ZwpPointerConstraintsV1);
