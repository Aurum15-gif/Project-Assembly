//! Programs for the X window system, such as Steam and Windows games under Wine. Xwayland is their
//! server: it shows their windows as surfaces here, and this part is their window manager.

use std::fs::Permissions;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

use smithay::desktop::Window;
use smithay::reexports::calloop::LoopHandle;
use smithay::reexports::wayland_server::protocol::wl_surface::WlSurface;
use smithay::reexports::wayland_server::{Client, Display};
use smithay::utils::{IsAlive, Logical, Rectangle};
use smithay::wayland::selection::SelectionTarget;
use smithay::wayland::selection::data_device::{clear_data_device_selection, request_data_device_client_selection, set_data_device_selection};
use smithay::wayland::selection::primary_selection::{clear_primary_selection, request_primary_client_selection, set_primary_selection};
use smithay::wayland::xwayland_shell::{XWaylandShellHandler, XWaylandShellState};
use smithay::xwayland::xwm::{Reorder, ResizeEdge, WmWindowProperty, X11Window, XwmId};
use smithay::xwayland::{X11Surface, X11Wm, XWayland, XWaylandEvent, XwmHandler};
use smithay::delegate_xwayland_shell;

use crate::desktop::{Desktop, Extent, Shown};
use crate::focus::Focus;
use crate::input::Drag;
use crate::layout::{self, Edges, Rect};

/// A window of an X program that nobody manages, such as a menu.
pub struct Floating {
    pub window: X11Surface,
    pub surface: Option<WlSurface>,
}

/// The X server and the connection to it.
pub struct XPrograms {
    shell: XWaylandShellState,
    manager: Option<X11Wm>,
    server: Option<Client>,
    events: Option<LoopHandle<'static, Desktop>>,
    /// The number that programs find the server by.
    pub display: Option<u32>,
}

impl XPrograms {
    pub fn new(display: &Display<Desktop>) -> XPrograms {
        XPrograms { shell: XWaylandShellState::new::<Desktop>(&display.handle()), manager: None, server: None, events: None, display: None }
    }

    pub fn raise(&mut self, window: &X11Surface) {
        if let Some(manager) = &mut self.manager {
            let _ = manager.raise_window(window);
        }
    }

    /// Tell X programs what they can paste.
    pub fn offer(&mut self, target: SelectionTarget, kinds: Option<Vec<String>>) {
        if let Some(manager) = &mut self.manager && let Err(error) = manager.new_selection(target, kinds) {
            eprintln!("X programs cannot paste: {error}");
        }
    }

    pub fn send(&mut self, target: SelectionTarget, kind: String, file: OwnedFd) {
        if let (Some(manager), Some(events)) = (&mut self.manager, &self.events)
            && let Err(error) = manager.send_selection(target, kind, file, events.clone())
        {
            eprintln!("The contents of an X program cannot be pasted: {error}");
        }
    }

    /// The surface of a window. Older servers, as in Debian 12, only tell its number.
    #[expect(deprecated)]
    fn surface_of(&self, window: &X11Surface, taken: &[WlSurface], display: &smithay::reexports::wayland_server::DisplayHandle) -> Option<WlSurface> {
        window.wl_surface().or_else(|| {
            let server = self.server.as_ref()?;
            server.object_from_protocol_id::<WlSurface>(display, window.wl_surface_id()?).ok()
        }).filter(|surface| surface.alive() && !taken.contains(surface))
    }
}

impl Desktop {
    /// Start the server for X programs. They can connect at once, and wait until it is ready.
    pub fn start_x(&mut self, events: &LoopHandle<'static, Desktop>) -> std::io::Result<()> {
        // The server's socket is in this directory, which any user may use and which may be missing.
        const SOCKETS: &str = "/tmp/.X11-unix";
        if std::fs::create_dir(SOCKETS).is_ok() {
            std::fs::set_permissions(SOCKETS, Permissions::from_mode(0o1777))?;
        }
        let nothing: [(&str, &str); 0] = [];
        let (server, client) = XWayland::spawn(&self.display, None, nothing, true, Stdio::null(), Stdio::inherit(), |_| ())?;
        self.x.display = Some(server.display_number());
        self.x.events = Some(events.clone());
        let handle = events.clone();
        events.insert_source(server, move |event, _, desktop: &mut Desktop| match event {
            XWaylandEvent::Ready { x11_socket, .. } => match X11Wm::start_wm(handle.clone(), x11_socket, client.clone()) {
                Ok(manager) => {
                    desktop.x.manager = Some(manager);
                    desktop.x.server = Some(client.clone());
                }
                Err(error) => eprintln!("X programs cannot have windows: {error}"),
            },
            XWaylandEvent::Error => {
                desktop.x.display = None;
                eprintln!("The server for X programs does not start");
            }
        }).map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(())
    }

    /// The number that X programs find their server by.
    pub fn x_display(&self) -> Option<u32> {
        self.x.display
    }

    /// Whether X programs can have windows now.
    pub fn x_ready(&self) -> bool {
        self.x.manager.is_some()
    }

    fn of_x(&mut self, window: &X11Surface) -> Option<&mut Shown> {
        self.windows.iter_mut().find(|shown| shown.window.x11_surface() == Some(window))
    }

    fn number_of_x(&self, window: &X11Surface) -> Option<u32> {
        self.windows.iter().find(|shown| shown.window.x11_surface() == Some(window)).map(|shown| shown.number)
    }

    /// Find the surfaces of new windows, and tell the server where windows are, as programs place
    /// their menus by that.
    pub(crate) fn settle_x(&mut self) {
        if self.x.manager.is_none() {
            return;
        }
        let mut taken: Vec<WlSurface> = self.windows.iter().filter_map(|shown| shown.x_surface.clone())
            .chain(self.floating.iter().filter_map(|floating| floating.surface.clone())).collect();
        let mut found = Vec::new();
        for shown in self.windows.iter_mut().filter(|shown| shown.x_surface.is_none()) {
            if let Some(window) = shown.window.x11_surface() && let Some(surface) = self.x.surface_of(window, &taken, &self.display) {
                taken.push(surface.clone());
                found.push(surface.clone());
                shown.x_surface = Some(surface);
            }
        }
        for floating in self.floating.iter_mut().filter(|floating| floating.surface.is_none()) {
            floating.surface = self.x.surface_of(&floating.window, &taken, &self.display);
            taken.extend(floating.surface.clone());
            self.changed |= floating.surface.is_some();
        }
        // It may have contents already.
        for surface in found {
            self.contents_changed(&surface);
        }
        if matches!(self.drag, Some(Drag::Window { .. })) {
            return;
        }
        for shown in &self.windows {
            if let Some(window) = shown.window.x11_surface() && shown.place.size.w > 0 && window.geometry() != shown.place {
                let _ = window.configure(shown.place);
            }
        }
    }

    /// The window in this place of the list belongs to an X program, and has drawn itself.
    pub(crate) fn x_contents_changed(&mut self, place: usize, others: usize) {
        let area = self.work_area();
        let Some(shown) = self.windows.get_mut(place).filter(|shown| !shown.mapped) else { return };
        let (Some(window), Some(surface)) = (shown.window.x11_surface().cloned(), shown.x_surface.clone()) else { return };
        if !smithay::backend::renderer::utils::with_renderer_surface_state(&surface, |state| state.buffer().is_some()).unwrap_or(false) {
            return;
        }
        shown.mapped = true;
        shown.before = layout::new_place(window.geometry().size, area, shown.framed, others);
        if shown.extent == Extent::Free {
            shown.place = shown.before;
        }
        let number = shown.number;
        self.output.enter(&surface);
        self.activate(number);
    }

    /// The server makes a window of an X program as large as it is told, so nothing has to be awaited.
    pub(crate) fn extend_x(&mut self, number: u32, extent: Extent) {
        let area = self.work_area();
        let screen = self.screen;
        let Some(shown) = self.windows.iter_mut().find(|shown| shown.number == number) else { return };
        let Some(window) = shown.window.x11_surface().cloned() else { return };
        if shown.extent == Extent::Free && extent != Extent::Free {
            shown.before = shown.place;
        }
        shown.extent = extent;
        shown.pulled = None;
        shown.place = match extent {
            Extent::Free => shown.before,
            Extent::Maximized => layout::maximized(area, shown.framed),
            Extent::Fullscreen => Rect::from_size(screen),
        };
        let _ = window.set_maximized(extent == Extent::Maximized);
        let _ = window.set_fullscreen(extent == Extent::Fullscreen);
        self.changed = true;
        self.point_again();
    }

    fn without_x(&mut self, window: &X11Surface) {
        self.floating.retain(|floating| floating.window != *window);
        let before = self.windows.len();
        self.windows.retain(|shown| shown.window.x11_surface() != Some(window));
        self.changed = true;
        if self.windows.len() != before {
            self.focus_front();
        } else {
            self.point_again();
        }
    }

    /// A program asks for this extent, which it may have already.
    fn ask_x(&mut self, window: &X11Surface, extent: Extent, wanted: bool) {
        let Some((number, now)) = self.of_x(window).map(|shown| (shown.number, shown.extent)) else { return };
        match (wanted, now == extent) {
            (true, false) => self.extend(number, extent),
            (false, true) => self.extend(number, Extent::Free),
            _ => {}
        }
    }
}

impl XWaylandShellHandler for Desktop {
    fn xwayland_shell_state(&mut self) -> &mut XWaylandShellState {
        &mut self.x.shell
    }
}

impl XwmHandler for Desktop {
    fn xwm_state(&mut self, _: XwmId) -> &mut X11Wm {
        self.x.manager.as_mut().expect("only the manager calls this")
    }

    fn new_window(&mut self, _: XwmId, _: X11Surface) {}
    fn new_override_redirect_window(&mut self, _: XwmId, _: X11Surface) {}

    fn map_window_request(&mut self, _: XwmId, window: X11Surface) {
        if let Err(error) = window.set_mapped(true) {
            return eprintln!("The window of an X program does not open: {error}");
        }
        self.last_number += 1;
        self.windows.push(Shown {
            number: self.last_number, x_surface: None, place: Rect::default(), extent: Extent::Free, before: Rect::default(), pulled: None,
            title: window.title(), app: window.class(), framed: !window.is_decorated(), minimized: false, mapped: false,
            window: Window::new_x11_window(window.clone()),
        });
        let extent = match (window.is_fullscreen(), window.is_maximized()) {
            (true, _) => Extent::Fullscreen,
            (_, true) => Extent::Maximized,
            _ => return,
        };
        self.extend(self.last_number, extent);
    }

    fn mapped_override_redirect_window(&mut self, _: XwmId, window: X11Surface) {
        self.floating.push(Floating { window, surface: None });
    }

    fn unmapped_window(&mut self, _: XwmId, window: X11Surface) {
        self.without_x(&window);
        if !window.is_override_redirect() {
            let _ = window.set_mapped(false);
        }
    }

    fn destroyed_window(&mut self, _: XwmId, window: X11Surface) {
        self.without_x(&window);
    }

    /// A program can always choose the size of its window. The place too, before the window is there or if
    /// it draws its own title bar.
    fn configure_request(&mut self, _: XwmId, window: X11Surface, x: Option<i32>, y: Option<i32>, w: Option<u32>, h: Option<u32>, _: Option<Reorder>) {
        let mut wanted = window.geometry();
        wanted.size.w = w.map_or(wanted.size.w, |w| w as i32);
        wanted.size.h = h.map_or(wanted.size.h, |h| h as i32);
        let area = self.work_area();
        match self.of_x(&window) {
            Some(shown) if shown.mapped => {
                if shown.extent != Extent::Free {
                    return;
                }
                shown.place.size = wanted.size;
                if !shown.framed {
                    shown.place.loc = (x.unwrap_or(shown.place.loc.x), y.unwrap_or(shown.place.loc.y)).into();
                    shown.place = layout::keep_reachable(shown.place, area);
                }
                self.changed = true;
            }
            _ => {
                wanted.loc = (x.unwrap_or(wanted.loc.x), y.unwrap_or(wanted.loc.y)).into();
                let _ = window.configure(wanted);
            }
        }
    }

    fn configure_notify(&mut self, _: XwmId, window: X11Surface, _: Rectangle<i32, Logical>, _: Option<X11Window>) {
        self.changed |= self.floating.iter().any(|floating| floating.window == window);
    }

    fn property_notify(&mut self, _: XwmId, window: X11Surface, property: WmWindowProperty) {
        let area = self.work_area();
        let Some(shown) = self.of_x(&window) else { return };
        match property {
            WmWindowProperty::Title => shown.title = window.title(),
            WmWindowProperty::Class => shown.app = window.class(),
            WmWindowProperty::MotifHints => {
                shown.framed = !window.is_decorated();
                if shown.extent == Extent::Maximized {
                    shown.place = layout::maximized(area, shown.framed);
                }
            }
            _ => return,
        }
        self.changed = true;
    }

    fn maximize_request(&mut self, _: XwmId, window: X11Surface) {
        self.ask_x(&window, Extent::Maximized, true);
    }

    fn unmaximize_request(&mut self, _: XwmId, window: X11Surface) {
        self.ask_x(&window, Extent::Maximized, false);
    }

    fn fullscreen_request(&mut self, _: XwmId, window: X11Surface) {
        self.ask_x(&window, Extent::Fullscreen, true);
    }

    fn unfullscreen_request(&mut self, _: XwmId, window: X11Surface) {
        self.ask_x(&window, Extent::Fullscreen, false);
    }

    fn minimize_request(&mut self, _: XwmId, window: X11Surface) {
        if let Some(number) = self.number_of_x(&window) {
            self.minimize(number);
        }
    }

    fn unminimize_request(&mut self, _: XwmId, window: X11Surface) {
        if let Some(number) = self.number_of_x(&window) {
            self.activate(number);
        }
    }

    fn move_request(&mut self, _: XwmId, window: X11Surface, _: u32) {
        let Some(number) = self.number_of_x(&window).filter(|_| self.pointer.is_grabbed()) else { return };
        self.take_from_app(smithay::utils::SERIAL_COUNTER.next_serial());
        self.begin_move(number);
    }

    fn resize_request(&mut self, _: XwmId, window: X11Surface, _: u32, edge: ResizeEdge) {
        let from = self.mouse;
        let edges = Edges {
            left: matches!(edge, ResizeEdge::Left | ResizeEdge::TopLeft | ResizeEdge::BottomLeft),
            right: matches!(edge, ResizeEdge::Right | ResizeEdge::TopRight | ResizeEdge::BottomRight),
            top: matches!(edge, ResizeEdge::Top | ResizeEdge::TopLeft | ResizeEdge::TopRight),
            bottom: matches!(edge, ResizeEdge::Bottom | ResizeEdge::BottomLeft | ResizeEdge::BottomRight),
        };
        let held = self.pointer.is_grabbed();
        let Some(shown) = self.of_x(&window).filter(|shown| held && shown.extent == Extent::Free) else { return };
        let drag = Drag::Edges { window: shown.number, edges, before: shown.place, from };
        self.take_from_app(smithay::utils::SERIAL_COUNTER.next_serial());
        self.drag = Some(drag);
    }

    /// Only the program that has the keys can paste.
    fn allow_selection_access(&mut self, _: XwmId, _: SelectionTarget) -> bool {
        matches!(self.keyboard.current_focus(), Some(Focus::X(..)))
    }

    /// An X program pastes what a Wayland app has copied.
    fn send_selection(&mut self, _: XwmId, target: SelectionTarget, kind: String, file: OwnedFd) {
        let sent = match target {
            SelectionTarget::Clipboard => request_data_device_client_selection(&self.seat, kind, file).map_err(|error| error.to_string()),
            SelectionTarget::Primary => request_primary_client_selection(&self.seat, kind, file).map_err(|error| error.to_string()),
        };
        if let Err(error) = sent {
            eprintln!("An X program cannot paste: {error}");
        }
    }

    fn new_selection(&mut self, _: XwmId, target: SelectionTarget, kinds: Vec<String>) {
        match target {
            SelectionTarget::Clipboard => set_data_device_selection(&self.display, &self.seat, kinds, ()),
            SelectionTarget::Primary => set_primary_selection(&self.display, &self.seat, kinds, ()),
        }
    }

    fn cleared_selection(&mut self, _: XwmId, target: SelectionTarget) {
        match target {
            SelectionTarget::Clipboard => clear_data_device_selection(&self.display, &self.seat),
            SelectionTarget::Primary => clear_primary_selection(&self.display, &self.seat),
        }
    }

    /// The server has ended, and all its programs with it. The next one starts at once.
    fn disconnected(&mut self, _: XwmId) {
        self.windows.retain(|shown| !shown.window.is_x11());
        self.floating.clear();
        (self.x.manager, self.x.server, self.x.display) = (None, None, None);
        self.focus_front();
        if let Some(events) = self.x.events.clone() && let Err(error) = self.start_x(&events) {
            eprintln!("The server for X programs does not start again: {error}");
        }
    }
}

delegate_xwayland_shell!(Desktop);
