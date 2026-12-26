//! A program for the X window system, with a real server. It runs in a thread, as the server can only
//! answer it while the desktop answers the server.

use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use desktop::Desktop;
use smithay::reexports::calloop::generic::Generic;
use smithay::reexports::calloop::{EventLoop, Interest, Mode, PostAction};
use smithay::reexports::wayland_server::Display;
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt, CreateWindowAux, EventMask, PropMode, WindowClass};
use x11rb::wrapper::ConnectionExt as _;

use crate::app::{SCREEN, Shared, picture};
use crate::{BLUE, GREEN};

const SIZE: (i32, i32) = (400, 300);
/// The place of its window, between the top and the taskbar and below a title bar.
const PLACE: (i32, i32) = ((SCREEN.0 - SIZE.0) / 2, (1032 - SIZE.1 + 32) / 2);
const MENU: (i32, i32) = (60, 40);

#[derive(Debug, PartialEq)]
enum News {
    Key(u8),
    /// The window has this place and size.
    Place(i16, i16, u16, u16),
    Close,
}

/// A window that opens a menu where it is clicked.
fn program(display: &str) -> Result<Receiver<News>, Box<dyn std::error::Error>> {
    let (news, heard) = channel();
    let display = display.to_owned();
    std::thread::spawn(move || {
        let (connection, screen) = x11rb::connect(Some(&display)).unwrap();
        let (root, depth) = (connection.setup().roots[screen].root, connection.setup().roots[screen].root_depth);
        let open = |place: (i16, i16), size: (i32, i32), color: u32, menu: bool| {
            let window = connection.generate_id().unwrap();
            let wanted = CreateWindowAux::new().background_pixel(color).override_redirect(u32::from(menu))
                .event_mask(EventMask::KEY_PRESS | EventMask::BUTTON_PRESS | EventMask::STRUCTURE_NOTIFY);
            connection.create_window(depth, window, root, place.0, place.1, size.0 as u16, size.1 as u16, 0, WindowClass::INPUT_OUTPUT, 0, &wanted).unwrap();
            window
        };
        let atom = |name: &[u8]| connection.intern_atom(false, name).unwrap().reply().unwrap().atom;
        let window = open((0, 0), SIZE, BLUE, false);
        let (protocols, delete) = (atom(b"WM_PROTOCOLS"), atom(b"WM_DELETE_WINDOW"));
        connection.change_property32(PropMode::REPLACE, window, protocols, AtomEnum::ATOM, &[delete]).unwrap();
        connection.change_property8(PropMode::REPLACE, window, AtomEnum::WM_CLASS, AtomEnum::STRING, b"steam\0steam\0").unwrap();
        connection.map_window(window).unwrap();
        connection.flush().unwrap();
        // It ends with the connection or with the test.
        while let Ok(event) = connection.wait_for_event() {
            let told = match event {
                Event::KeyPress(event) => news.send(News::Key(event.detail)),
                Event::ConfigureNotify(event) if event.window == window => news.send(News::Place(event.x, event.y, event.width, event.height)),
                Event::ClientMessage(event) if event.data.as_data32()[0] == delete => news.send(News::Close),
                Event::ButtonPress(event) => {
                    connection.map_window(open((event.root_x, event.root_y), MENU, GREEN, true)).unwrap();
                    connection.flush().unwrap();
                    Ok(())
                }
                _ => Ok(()),
            };
            if told.is_err() {
                return;
            }
        }
    });
    Ok(heard)
}

struct Running {
    events: EventLoop<'static, Desktop>,
    desktop: Desktop,
    time: u64,
    start: Instant,
}

impl Running {
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Desktop) -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !done(&mut self.desktop) {
            assert!(Instant::now() < end, "waited too long: {what}");
            self.events.dispatch(Duration::from_millis(10), &mut self.desktop).unwrap();
            self.desktop.drawn(self.start.elapsed());
            self.desktop.flush();
        }
    }

    fn shows(&mut self, what: &str, (x, y): (i32, i32), color: u32, there: bool) {
        self.until(what, |desktop| (picture(desktop)[(y * SCREEN.0 + x) as usize] == color) == there);
    }

    fn hears(&mut self, news: &Receiver<News>, wanted: News) {
        self.until(&format!("{wanted:?}"), |_| news.try_iter().any(|news| news == wanted));
    }

    fn move_to(&mut self, (x, y): (i32, i32)) {
        self.time += 1000;
        self.desktop.mouse_moved((-5000.0, -5000.0), self.time);
        self.desktop.mouse_moved((x.into(), y.into()), self.time);
    }

    fn click(&mut self, place: (i32, i32)) {
        self.move_to(place);
        for pressed in [true, false] {
            self.desktop.mouse_button(0x110, pressed, self.time);
        }
    }
}

#[test]
fn a_program_for_x_has_a_window_and_menus() {
    let shared = Shared::new("x", &[("steam", "Steam", "true")]);
    let events: EventLoop<'static, Desktop> = EventLoop::try_new().unwrap();
    let display = Display::new().unwrap();
    let mut desktop = Desktop::new(&display, SCREEN, 60_000, std::slice::from_ref(&shared.0), "none").unwrap();
    events.handle().insert_source(Generic::new(display, Interest::READ, Mode::Level), |_, display, desktop| {
        // SAFETY: the display stays where it is.
        unsafe { display.get_mut() }.dispatch_clients(desktop)?;
        Ok(PostAction::Continue)
    }).unwrap();
    desktop.start_x(&events.handle()).unwrap();
    let mut running = Running { events, desktop, time: 1_000_000, start: Instant::now() };
    running.until("the server is ready", |desktop| desktop.x_ready());
    let number = running.desktop.x_display().unwrap();
    let news = program(&format!(":{number}")).unwrap();

    let (x, y) = PLACE;
    running.shows("the window", PLACE, BLUE, true);
    assert_ne!(picture(&mut running.desktop)[((y - 1) * SCREEN.0 + x) as usize], BLUE);
    for pressed in [true, false] {
        running.desktop.key(30, pressed, 1_000_000);
    }
    // The numbers of X are higher by 8.
    running.hears(&news, News::Key(38));

    // Hold the title bar. Menus then open at the new place.
    running.move_to((x + 100, y - 10));
    running.desktop.mouse_button(0x110, true, running.time);
    running.desktop.mouse_moved((150.0, -40.0), running.time);
    running.desktop.mouse_button(0x110, false, running.time);
    let (x, y) = (x + 150, y - 40);
    running.shows("the moved window", (x + SIZE.0 - 1, y + SIZE.1 - 1), BLUE, true);
    let menu = (x + SIZE.0 - 20, y + 50);
    running.hears(&news, News::Place(x as i16, y as i16, SIZE.0 as u16, SIZE.1 as u16));
    running.click(menu);
    // The mouse is drawn over its first corner.
    running.shows("the menu", (menu.0 + MENU.0 - 1, menu.1 + MENU.1 - 1), GREEN, true);

    // The buttons of the title bar.
    running.click((x + SIZE.0 - 72, y - 10));
    running.hears(&news, News::Place(0, 32, 1920, 1000));
    running.shows("the large window", (5, 1000), BLUE, true);
    running.click((1910, 10));
    running.hears(&news, News::Close);
}
