//! The parts of the Wayland protocol in which the desktop only has to say where its state is.

use std::os::fd::OwnedFd;

use smithay::backend::renderer::utils::on_commit_buffer_handler;
use smithay::input::pointer::{CursorImageStatus, PointerHandle};
use smithay::input::{Seat, SeatHandler, SeatState};
use smithay::reexports::wayland_server::backend::{ClientData, ClientId, DisconnectReason};
use smithay::reexports::wayland_server::protocol::wl_buffer::WlBuffer;
use smithay::reexports::wayland_server::protocol::wl_surface::WlSurface;
use smithay::reexports::wayland_server::{Client, Resource};
use smithay::utils::{Logical, Point};
use smithay::wayland::buffer::BufferHandler;
use smithay::wayland::compositor::{CompositorClientState, CompositorHandler, CompositorState, get_parent, is_sync_subsurface};
use smithay::wayland::output::OutputHandler;
use smithay::wayland::pointer_constraints::{PointerConstraintsHandler, with_pointer_constraint};
use smithay::wayland::selection::data_device::{ClientDndGrabHandler, DataDeviceHandler, DataDeviceState, ServerDndGrabHandler, set_data_device_focus};
use smithay::wayland::selection::primary_selection::{PrimarySelectionHandler, PrimarySelectionState, set_primary_focus};
use smithay::wayland::selection::{SelectionHandler, SelectionSource, SelectionTarget};
use smithay::wayland::shm::{ShmHandler, ShmState};
use smithay::wayland::tablet_manager::TabletSeatHandler;
use smithay::{
    delegate_compositor, delegate_cursor_shape, delegate_data_device, delegate_kde_decoration, delegate_output, delegate_pointer_constraints,
    delegate_primary_selection, delegate_relative_pointer, delegate_seat, delegate_shm, delegate_viewporter, delegate_xdg_decoration,
    delegate_xdg_shell,
};
use smithay::desktop::PopupKind;

use smithay::xwayland::XWaylandClientData;

use crate::desktop::Desktop;
use crate::focus::Focus;

#[derive(Default)]
pub struct ClientState {
    compositor: CompositorClientState,
}

impl ClientData for ClientState {
    fn initialized(&self, _: ClientId) {}
    fn disconnected(&self, _: ClientId, _: DisconnectReason) {}
}

impl BufferHandler for Desktop {
    fn buffer_destroyed(&mut self, _: &WlBuffer) {}
}

impl ShmHandler for Desktop {
    fn shm_state(&self) -> &ShmState {
        &self.protocols.shm
    }
}

impl CompositorHandler for Desktop {
    fn compositor_state(&mut self) -> &mut CompositorState {
        &mut self.protocols.compositor
    }

    fn client_compositor_state<'a>(&self, client: &'a Client) -> &'a CompositorClientState {
        match client.get_data::<XWaylandClientData>() {
            Some(data) => &data.compositor_state,
            None => &client.get_data::<ClientState>().expect("every client gets this when it connects").compositor,
        }
    }

    fn commit(&mut self, surface: &WlSurface) {
        on_commit_buffer_handler::<Desktop>(surface);
        self.changed = true;
        self.popups.commit(surface);
        if let Some(PopupKind::Xdg(popup)) = self.popups.find_popup(surface) && !popup.is_initial_configure_sent() {
            let _ = popup.send_configure();
        }
        if is_sync_subsurface(surface) {
            return;
        }
        let mut root = surface.clone();
        while let Some(parent) = get_parent(&root) {
            root = parent;
        }
        self.contents_changed(&root);
    }
}

impl SeatHandler for Desktop {
    type KeyboardFocus = Focus;
    type PointerFocus = WlSurface;
    type TouchFocus = WlSurface;

    fn seat_state(&mut self) -> &mut SeatState<Desktop> {
        &mut self.protocols.seats
    }

    fn focus_changed(&mut self, seat: &Seat<Desktop>, focused: Option<&Focus>) {
        let client = focused.and_then(|focus| self.display.get_client(focus.surface().id()).ok());
        set_data_device_focus(&self.display, seat, client.clone());
        set_primary_focus(&self.display, seat, client);
    }

    fn cursor_image(&mut self, _: &Seat<Desktop>, image: CursorImageStatus) {
        self.cursor = image;
        self.changed = true;
    }
}

impl TabletSeatHandler for Desktop {}

impl PointerConstraintsHandler for Desktop {
    fn new_constraint(&mut self, _: &WlSurface, _: &PointerHandle<Desktop>) {
        self.hold_or_free_mouse();
    }

    /// While the mouse was held in place, the app has moved its own pointer.
    fn cursor_position_hint(&mut self, surface: &WlSurface, pointer: &PointerHandle<Desktop>, location: Point<f64, Logical>) {
        let held = with_pointer_constraint(surface, pointer, |constraint| constraint.is_some_and(|constraint| constraint.is_active()));
        if let Some(window) = self.windows.iter().find(|window| held && window.surface().as_ref() == Some(surface)) {
            self.mouse = self.on_screen(window.origin().to_f64() + location);
        }
    }
}

impl SelectionHandler for Desktop {
    type SelectionUserData = ();

    /// A Wayland app has copied something, which X programs can paste.
    fn new_selection(&mut self, target: SelectionTarget, source: Option<SelectionSource>, _: Seat<Desktop>) {
        self.x.offer(target, source.map(|source| source.mime_types()));
    }

    /// A Wayland app pastes what an X program has copied.
    fn send_selection(&mut self, target: SelectionTarget, kind: String, file: OwnedFd, _: Seat<Desktop>, _: &()) {
        self.x.send(target, kind, file);
    }
}

impl DataDeviceHandler for Desktop {
    fn data_device_state(&self) -> &DataDeviceState {
        &self.protocols.data
    }
}

impl ClientDndGrabHandler for Desktop {}
impl ServerDndGrabHandler for Desktop {}

impl PrimarySelectionHandler for Desktop {
    fn primary_selection_state(&self) -> &PrimarySelectionState {
        &self.protocols.selection
    }
}

impl OutputHandler for Desktop {}

delegate_compositor!(Desktop);
delegate_cursor_shape!(Desktop);
delegate_data_device!(Desktop);
delegate_kde_decoration!(Desktop);
delegate_output!(Desktop);
delegate_pointer_constraints!(Desktop);
delegate_primary_selection!(Desktop);
delegate_relative_pointer!(Desktop);
delegate_seat!(Desktop);
delegate_shm!(Desktop);
delegate_viewporter!(Desktop);
delegate_xdg_decoration!(Desktop);
delegate_xdg_shell!(Desktop);
