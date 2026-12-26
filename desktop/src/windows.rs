//! Windows: their life from the first message of an app to the last, and their size.

use smithay::desktop::{PopupKind, PopupPointerGrab, PopupKeyboardGrab, PopupUngrabStrategy, Window, WindowSurface, find_popup_root_surface, get_popup_toplevel_coords};
use smithay::input::pointer::Focus as GrabFocus;
use smithay::input::Seat;
use smithay::reexports::wayland_protocols::xdg::decoration::zv1::server::zxdg_toplevel_decoration_v1::Mode;
use smithay::reexports::wayland_protocols::xdg::shell::server::xdg_toplevel::{ResizeEdge, State};
use smithay::reexports::wayland_protocols_misc::server_decoration::server::org_kde_kwin_server_decoration::{Mode as KdeMode, OrgKdeKwinServerDecoration};
use smithay::reexports::wayland_server::WEnum;
use smithay::reexports::wayland_server::protocol::wl_output::WlOutput;
use smithay::reexports::wayland_server::protocol::wl_seat::WlSeat;
use smithay::reexports::wayland_server::protocol::wl_surface::WlSurface;
use smithay::utils::Serial;
use smithay::wayland::compositor::with_states;
use smithay::wayland::shell::kde::decoration::{KdeDecorationHandler, KdeDecorationState};
use smithay::wayland::shell::xdg::decoration::XdgDecorationHandler;
use smithay::wayland::shell::xdg::{PopupSurface, PositionerState, SurfaceCachedState, ToplevelSurface, XdgShellHandler, XdgShellState, XdgToplevelSurfaceData};

use crate::desktop::{Desktop, Extent, Shown};
use crate::focus::Focus;
use crate::input::Drag;
use crate::layout::{self, Edges, Rect};

impl Desktop {
    fn of(&mut self, surface: &ToplevelSurface) -> Option<&mut Shown> {
        self.windows.iter_mut().find(|window| window.window.toplevel() == Some(surface))
    }

    /// An app has new contents for the window with this surface.
    pub(crate) fn contents_changed(&mut self, surface: &WlSurface) {
        let area = self.work_area();
        let screen = self.screen;
        let kde = self.kde_framed.contains(surface);
        let Some(place) = self.windows.iter().position(|window| window.surface().as_ref() == Some(surface)) else { return };
        let others = self.windows.iter().filter(|window| window.visible()).count();
        let window = &mut self.windows[place];
        window.window.on_commit();
        let Some(toplevel) = window.window.toplevel().cloned() else { return self.x_contents_changed(place, others) };
        if !toplevel.is_initial_configure_sent() {
            toplevel.with_pending_state(|state| state.bounds = Some(layout::maximized(area, true).size));
            toplevel.send_configure();
            return;
        }
        let has_contents = smithay::backend::renderer::utils::with_renderer_surface_state(surface, |state| state.buffer().is_some()).unwrap_or(false);
        let was_mapped = std::mem::replace(&mut window.mapped, has_contents);
        if !has_contents {
            if was_mapped {
                self.focus_front();
            }
            return;
        }
        let state = toplevel.current_state();
        window.framed = kde || state.decoration_mode == Some(Mode::ServerSide);
        let extent = if state.states.contains(State::Fullscreen) {
            Extent::Fullscreen
        } else if state.states.contains(State::Maximized) {
            Extent::Maximized
        } else {
            Extent::Free
        };
        let size = window.window.geometry().size;
        let old = window.place;
        if !was_mapped {
            window.before = layout::new_place(size, area, window.framed, others);
            window.place = window.before;
        }
        window.place = match extent {
            Extent::Fullscreen => Rect::new((0, 0).into(), screen),
            Extent::Maximized => Rect::new(layout::maximized(area, window.framed).loc, size),
            Extent::Free if window.extent != Extent::Free => Rect::new(window.before.loc, size),
            Extent::Free => match window.pulled {
                Some((edges, before)) => layout::anchored(before, size, edges),
                None => Rect::new(window.place.loc, size),
            },
        };
        window.extent = extent;
        let (number, moved) = (window.number, window.place != old);
        if !was_mapped {
            self.output.enter(surface);
            self.activate(number);
        } else if moved {
            self.point_again();
        }
    }

    /// Ask the window to lie on the screen in this way. It moves once it has drawn itself so.
    pub(crate) fn extend(&mut self, number: u32, extent: Extent) {
        let area = self.work_area();
        let screen = self.screen;
        let Some(window) = self.windows.iter_mut().find(|window| window.number == number) else { return };
        let Some(toplevel) = window.window.toplevel().cloned() else { return self.extend_x(number, extent) };
        if window.mapped && window.extent == Extent::Free && extent != Extent::Free {
            window.before = window.place;
        }
        window.pulled = None;
        let framed = window.framed;
        let before = window.before.size;
        toplevel.with_pending_state(|state| {
            state.states.unset(State::Maximized);
            state.states.unset(State::Fullscreen);
            state.size = match extent {
                Extent::Free => (before.w > 0).then_some(before),
                Extent::Maximized => {
                    state.states.set(State::Maximized);
                    let framed = framed || state.decoration_mode == Some(Mode::ServerSide);
                    Some(layout::maximized(area, framed).size)
                }
                Extent::Fullscreen => {
                    state.states.set(State::Fullscreen);
                    Some(screen)
                }
            };
        });
        // Before the first contents this waits for the first answer.
        if toplevel.is_initial_configure_sent() {
            toplevel.send_configure();
        }
    }

    pub(crate) fn toggle_maximized(&mut self, number: u32) {
        let maximized = self.windows.iter().any(|window| window.number == number && window.extent == Extent::Maximized);
        self.extend(number, if maximized { Extent::Free } else { Extent::Maximized });
    }

    pub(crate) fn minimize(&mut self, number: u32) {
        let Some(place) = self.windows.iter().position(|window| window.number == number) else { return };
        let mut window = self.windows.remove(place);
        window.minimized = true;
        // It is also the last that Alt and Tab get to.
        self.windows.insert(0, window);
        self.focus_front();
    }

    pub(crate) fn close(&mut self, number: u32) {
        if let Some(window) = self.windows.iter().find(|window| window.number == number) {
            match window.window.underlying_surface() {
                WindowSurface::Wayland(toplevel) => toplevel.send_close(),
                WindowSurface::X11(surface) => drop(surface.close()),
            }
        }
    }

    /// The mouse has pulled the edges of a window by this much since `before`.
    pub(crate) fn pull(&mut self, number: u32, edges: Edges, before: Rect, by: smithay::utils::Point<i32, smithay::utils::Logical>) {
        let Some(window) = self.windows.iter_mut().find(|window| window.number == number) else { return };
        let Some(toplevel) = window.window.toplevel().cloned() else {
            if let Some(surface) = window.window.x11_surface() {
                let size = layout::resized(before.size, edges, by, surface.min_size().unwrap_or_default(), surface.max_size().unwrap_or_default());
                window.place = layout::anchored(before, size, edges);
            }
            return;
        };
        let (least, most) = with_states(toplevel.wl_surface(), |states| {
            let mut cached = states.cached_state.get::<SurfaceCachedState>();
            (cached.current().min_size, cached.current().max_size)
        });
        window.pulled = Some((edges, before));
        let size = layout::resized(before.size, edges, by, least, most);
        toplevel.with_pending_state(|state| state.size = Some(size));
        toplevel.send_pending_configure();
    }

    /// A popup stays on the screen, and above the taskbar.
    fn place_popup(&self, popup: &PopupSurface) {
        let kind = PopupKind::Xdg(popup.clone());
        let Ok(root) = find_popup_root_surface(&kind) else { return };
        let Some(window) = self.windows.iter().find(|window| window.surface().as_ref() == Some(&root)) else { return };
        let mut area = if window.extent == Extent::Fullscreen { Rect::from_size(self.screen) } else { self.work_area() };
        area.loc -= window.place.loc + get_popup_toplevel_coords(&kind);
        popup.with_pending_state(|state| state.geometry = state.positioner.get_unconstrained_geometry(area));
    }
}

impl XdgShellHandler for Desktop {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.protocols.shell
    }

    fn new_toplevel(&mut self, surface: ToplevelSurface) {
        self.last_number += 1;
        self.windows.push(Shown {
            number: self.last_number, window: Window::new_wayland_window(surface), x_surface: None, place: Rect::default(), extent: Extent::Free,
            before: Rect::default(), pulled: None, title: String::new(), app: String::new(), framed: false, minimized: false, mapped: false,
        });
    }

    fn toplevel_destroyed(&mut self, surface: ToplevelSurface) {
        self.windows.retain(|window| window.window.toplevel() != Some(&surface));
        self.kde_framed.retain(|framed| framed != surface.wl_surface());
        self.focus_front();
    }

    fn title_changed(&mut self, surface: ToplevelSurface) {
        let title = with_states(surface.wl_surface(), |states| {
            states.data_map.get::<XdgToplevelSurfaceData>().and_then(|data| data.lock().unwrap().title.clone())
        });
        if let Some(window) = self.of(&surface) {
            window.title = title.unwrap_or_default();
            self.changed = true;
        }
    }

    fn app_id_changed(&mut self, surface: ToplevelSurface) {
        let app = with_states(surface.wl_surface(), |states| {
            states.data_map.get::<XdgToplevelSurfaceData>().and_then(|data| data.lock().unwrap().app_id.clone())
        });
        if let Some(window) = self.of(&surface) {
            window.app = app.unwrap_or_default();
            self.changed = true;
        }
    }

    fn move_request(&mut self, surface: ToplevelSurface, _: WlSeat, serial: Serial) {
        let Some(number) = self.of(&surface).map(|window| window.number) else { return };
        if self.pointer.has_grab(serial) {
            self.take_from_app(serial);
            self.begin_move(number);
        }
    }

    fn resize_request(&mut self, surface: ToplevelSurface, _: WlSeat, serial: Serial, edges: ResizeEdge) {
        let mouse = self.mouse;
        let has = |sides: [ResizeEdge; 3]| sides.contains(&edges);
        let edges = Edges {
            left: has([ResizeEdge::Left, ResizeEdge::TopLeft, ResizeEdge::BottomLeft]),
            right: has([ResizeEdge::Right, ResizeEdge::TopRight, ResizeEdge::BottomRight]),
            top: has([ResizeEdge::Top, ResizeEdge::TopLeft, ResizeEdge::TopRight]),
            bottom: has([ResizeEdge::Bottom, ResizeEdge::BottomLeft, ResizeEdge::BottomRight]),
        };
        let pointer = self.pointer.clone();
        let Some(window) = self.of(&surface).filter(|window| window.extent == Extent::Free && pointer.has_grab(serial)) else { return };
        let drag = Drag::Edges { window: window.number, edges, before: window.place, from: mouse };
        self.take_from_app(serial);
        self.drag = Some(drag);
    }

    fn maximize_request(&mut self, surface: ToplevelSurface) {
        if let Some(number) = self.of(&surface).map(|window| window.number) {
            self.extend(number, Extent::Maximized);
        }
    }

    fn unmaximize_request(&mut self, surface: ToplevelSurface) {
        if let Some(number) = self.of(&surface).map(|window| window.number) {
            self.extend(number, Extent::Free);
        }
    }

    fn fullscreen_request(&mut self, surface: ToplevelSurface, _: Option<WlOutput>) {
        if let Some(number) = self.of(&surface).map(|window| window.number) {
            self.extend(number, Extent::Fullscreen);
        }
    }

    fn unfullscreen_request(&mut self, surface: ToplevelSurface) {
        if let Some(number) = self.of(&surface).map(|window| window.number) {
            self.extend(number, Extent::Free);
        }
    }

    fn minimize_request(&mut self, surface: ToplevelSurface) {
        if let Some(number) = self.of(&surface).map(|window| window.number) {
            self.minimize(number);
        }
    }

    fn new_popup(&mut self, surface: PopupSurface, _: PositionerState) {
        self.place_popup(&surface);
        let _ = self.popups.track_popup(PopupKind::Xdg(surface));
    }

    fn reposition_request(&mut self, surface: PopupSurface, positioner: PositionerState, token: u32) {
        surface.with_pending_state(|state| state.positioner = positioner);
        self.place_popup(&surface);
        surface.send_repositioned(token);
    }

    fn popup_destroyed(&mut self, _: PopupSurface) {
        self.changed = true;
    }

    /// An open menu gets all input, and a click elsewhere closes it.
    fn grab(&mut self, surface: PopupSurface, seat: WlSeat, serial: Serial) {
        let Some(seat) = Seat::<Desktop>::from_resource(&seat) else { return };
        let popup = PopupKind::Xdg(surface);
        let Ok(root) = find_popup_root_surface(&popup) else { return };
        let Ok(mut grab) = self.popups.grab_popup(Focus::Surface(root), popup, &seat, serial) else { return };
        let (keyboard, pointer) = (self.keyboard.clone(), self.pointer.clone());
        let previous = grab.previous_serial().unwrap_or(serial);
        let others = (keyboard.is_grabbed() && !(keyboard.has_grab(serial) || keyboard.has_grab(previous)))
            || (pointer.is_grabbed() && !(pointer.has_grab(serial) || pointer.has_grab(previous)));
        if others {
            grab.ungrab(PopupUngrabStrategy::All);
            return;
        }
        keyboard.set_focus(self, grab.current_grab(), serial);
        keyboard.set_grab(self, PopupKeyboardGrab::new(&grab), serial);
        pointer.set_grab(self, PopupPointerGrab::new(&grab), serial, GrabFocus::Keep);
    }
}

impl XdgDecorationHandler for Desktop {
    fn new_decoration(&mut self, toplevel: ToplevelSurface) {
        XdgDecorationHandler::request_mode(self, toplevel, Mode::ServerSide);
    }

    fn request_mode(&mut self, toplevel: ToplevelSurface, mode: Mode) {
        toplevel.with_pending_state(|state| state.decoration_mode = Some(mode));
        if toplevel.is_initial_configure_sent() {
            toplevel.send_pending_configure();
        }
    }

    fn unset_mode(&mut self, toplevel: ToplevelSurface) {
        XdgDecorationHandler::request_mode(self, toplevel, Mode::ServerSide);
    }
}

impl KdeDecorationHandler for Desktop {
    fn kde_decoration_state(&self) -> &KdeDecorationState {
        &self.protocols.kde
    }

    fn request_mode(&mut self, surface: &WlSurface, decoration: &OrgKdeKwinServerDecoration, mode: WEnum<KdeMode>) {
        let WEnum::Value(mode) = mode else { return };
        self.kde_framed.retain(|framed| framed != surface);
        if mode == KdeMode::Server {
            self.kde_framed.push(surface.clone());
        }
        decoration.mode(mode);
    }

    fn release(&mut self, _: &OrgKdeKwinServerDecoration, surface: &WlSurface) {
        self.kde_framed.retain(|framed| framed != surface);
    }
}
