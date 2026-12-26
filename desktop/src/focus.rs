//! What can have the keys: a surface of an app, or a window of an X program, whose server also has
//! to hear of it.

use std::borrow::Cow;

use smithay::backend::input::KeyState;
use smithay::desktop::PopupKind;
use smithay::input::Seat;
use smithay::input::keyboard::{KeyboardTarget, KeysymHandle, ModifiersState};
use smithay::reexports::wayland_server::protocol::wl_surface::WlSurface;
use smithay::utils::{IsAlive, Serial};
use smithay::wayland::seat::WaylandFocus;
use smithay::xwayland::X11Surface;

use crate::desktop::Desktop;

#[derive(Clone, Debug, PartialEq)]
pub enum Focus {
    Surface(WlSurface),
    X(X11Surface, WlSurface),
}

impl Focus {
    pub fn surface(&self) -> &WlSurface {
        match self {
            Focus::Surface(surface) | Focus::X(_, surface) => surface,
        }
    }

    /// Smithay passes keys on itself only if the X server is new enough to tell it the surface.
    fn passed_on(&self) -> bool {
        matches!(self, Focus::X(window, _) if window.wl_surface().is_some())
    }
}

impl KeyboardTarget<Desktop> for Focus {
    fn enter(&self, seat: &Seat<Desktop>, desktop: &mut Desktop, keys: Vec<KeysymHandle<'_>>, serial: Serial) {
        if let Focus::X(window, _) = self {
            if self.passed_on() {
                return KeyboardTarget::enter(window, seat, desktop, keys, serial);
            }
            KeyboardTarget::enter(window, seat, desktop, Vec::new(), serial);
        }
        KeyboardTarget::enter(self.surface(), seat, desktop, keys, serial);
    }

    fn leave(&self, seat: &Seat<Desktop>, desktop: &mut Desktop, serial: Serial) {
        let passed_on = self.passed_on();
        if let Focus::X(window, _) = self {
            KeyboardTarget::leave(window, seat, desktop, serial);
        }
        if !passed_on {
            KeyboardTarget::leave(self.surface(), seat, desktop, serial);
        }
    }

    fn key(&self, seat: &Seat<Desktop>, desktop: &mut Desktop, key: KeysymHandle<'_>, state: KeyState, serial: Serial, time: u32) {
        KeyboardTarget::key(self.surface(), seat, desktop, key, state, serial, time);
    }

    fn modifiers(&self, seat: &Seat<Desktop>, desktop: &mut Desktop, modifiers: ModifiersState, serial: Serial) {
        KeyboardTarget::modifiers(self.surface(), seat, desktop, modifiers, serial);
    }
}

impl IsAlive for Focus {
    fn alive(&self) -> bool {
        self.surface().alive()
    }
}

impl WaylandFocus for Focus {
    fn wl_surface(&self) -> Option<Cow<'_, WlSurface>> {
        Some(Cow::Borrowed(self.surface()))
    }
}

impl From<PopupKind> for Focus {
    fn from(popup: PopupKind) -> Focus {
        Focus::Surface(popup.wl_surface().clone())
    }
}

/// Where the mouse is while a menu is open.
impl From<Focus> for WlSurface {
    fn from(focus: Focus) -> WlSurface {
        focus.surface().clone()
    }
}
